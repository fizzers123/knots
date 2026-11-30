"""Signals: facts derived from a ticket and its entity graph, each with evidence links.

The regime data maps signals to criteria (``criteriaSignals``); this module only says
which signals are present. Entities classified ``cid`` never appear in an evidence link:
they only raise ``cid_affected``, with the ticket as evidence.

A ``data_breach`` ticket adds the signals of its assessment (``BreachSignal``, ADR 0028
PD2): :func:`breach_signals` reads them from ``TicketFacts.breach``, never from the
graph. Their evidence is the ticket itself; a link never carries a category, a count or
any other value of the assessment.
"""

from collections.abc import Iterable

from vibesoar_compliance.documents import Signal
from vibesoar_compliance.facts import BreachFacts, TicketFacts
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.breaches import (
    EU_MEMBER_STATES,
    BreachRiskRating,
    BreachSignal,
    Jurisdiction,
    SubjectInformation,
)
from vibesoar_contracts.compliance import EvidenceLink
from vibesoar_contracts.entities import Entity
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind, Priority, TicketType

IOC_KINDS = frozenset({EntityKind.IP, EntityKind.DOMAIN, EntityKind.FILE})
MALICIOUS_VERDICTS = frozenset({"malicious", "suspicious"})
C2_LABELS = frozenset({"c2", "command-and-control"})
STEALER_LABELS = frozenset({"stealer", "infostealer", "credential-theft", "credential_theft"})
PHISHING_LABELS = frozenset({"phishing"})
CRITICALITY = frozenset({"high", "critical"})
CONTAINED_STATES = frozenset({"contained", "eradication", "recovery", "resolved"})
MAX_LINKS_PER_SIGNAL = 10
ALWAYS_SENSITIVE = frozenset(
    {"special_category", "health", "criminal_proceedings", "social_assistance"}
)
"""Data categories code always counts as sensitive, whatever the ``privacy`` version says
(FADP Art. 5 let. c, GDPR Art. 9 and 10, ADR 0028 PD2). A version may add to them."""
RISK_PRESENT = frozenset({BreachRiskRating.RISK, BreachRiskRating.HIGH})


def text_attribute(entity: Entity, key: str) -> str | None:
    value = entity.attributes.get(key)
    return value if isinstance(value, str) else None


def strings(value: JsonValue) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def labels(entity: Entity) -> set[str]:
    return {label.lower() for label in strings(entity.attributes.get("labels"))}


def is_cid(entity: Entity) -> bool:
    """Classified ``cid``, or an unknown classification (fail closed)."""
    value = entity.attributes.get("classification", Classification.INTERNAL.value)
    return value not in (Classification.INTERNAL.value, Classification.CONFIDENTIAL.value)


def is_ioc(entity: Entity) -> bool:
    if entity.kind not in IOC_KINDS:
        return False
    verdict = (text_attribute(entity, "verdict") or "").lower()
    return bool(labels(entity)) or verdict in MALICIOUS_VERDICTS


def is_critical(entity: Entity) -> bool:
    if entity.attributes.get("critical") is True:
        return True
    return (text_attribute(entity, "criticality") or "").lower() in CRITICALITY


def shareable(facts: TicketFacts) -> dict[str, Entity]:
    """The ticket's entities without CID, by id."""
    return {e.id: e for e in facts.entities if not is_cid(e)}


def compromised_devices(facts: TicketFacts) -> set[str]:
    """Devices on which a process executed a malicious file."""
    entities = shareable(facts)
    executing = {
        edge.from_
        for edge in facts.edges
        if edge.kind is EdgeKind.EXECUTED
        and edge.to in entities
        and entities[edge.to].kind is EntityKind.FILE
        and is_ioc(entities[edge.to])
    }
    return {
        edge.to
        for edge in facts.edges
        if edge.kind is EdgeKind.RUNS_ON
        and edge.from_ in executing
        and edge.to in entities
        and entities[edge.to].kind is EntityKind.DEVICE
    }


def is_contained(facts: TicketFacts) -> bool:
    endpoint = facts.context.get("endpoint", {})
    return facts.state in CONTAINED_STATES or endpoint.get("isolated") is True


class _Found:
    def __init__(self) -> None:
        self.links: dict[Signal, list[EvidenceLink]] = {}

    def add(self, signal: Signal, label: str, ref: str) -> None:
        links = self.links.setdefault(signal, [])
        if len(links) >= MAX_LINKS_PER_SIGNAL or any(link.ref == ref for link in links):
            return
        links.append(EvidenceLink(label=label[:200], ref=ref[:256]))


def _entity_signals(found: _Found, entities: dict[str, Entity]) -> None:
    for entity in sorted(entities.values(), key=lambda e: e.id):
        tags = labels(entity)
        if is_ioc(entity) and tags & STEALER_LABELS:
            found.add(
                Signal.CREDENTIAL_THEFT,
                f"Credential stealer indicator {entity.display_name}",
                entity.id,
            )
        if tags & PHISHING_LABELS:
            found.add(Signal.PHISHING, f"Phishing indicator {entity.display_name}", entity.id)
        if is_critical(entity):
            found.add(
                Signal.CRITICAL_ASSET_AFFECTED, f"Critical asset {entity.display_name}", entity.id
            )
        if (text_attribute(entity, "jurisdiction") or "").lower() == "eu":
            found.add(Signal.EU_ENTITY_AFFECTED, f"EU entity {entity.display_name}", entity.id)


def _edge_signals(found: _Found, facts: TicketFacts, entities: dict[str, Entity]) -> None:
    compromised = compromised_devices(facts)
    for edge in sorted(facts.edges, key=lambda e: (e.from_, e.to, e.kind.value)):
        source, target = entities.get(edge.from_), entities.get(edge.to)
        if source is None or target is None:
            continue
        if edge.kind is EdgeKind.EXECUTED and target.kind is EntityKind.FILE and is_ioc(target):
            found.add(
                Signal.MALWARE_EXECUTED,
                f"Malicious file executed: {target.display_name}",
                target.id,
            )
        if edge.kind is EdgeKind.COMMUNICATES_WITH:
            for end in (source, target):
                if labels(end) & C2_LABELS:
                    found.add(
                        Signal.C2_COMMUNICATION, f"C2 communication with {end.display_name}", end.id
                    )
        if edge.kind is EdgeKind.HAS_VULNERABILITY and source.id in compromised:
            found.add(
                Signal.VULNERABILITY_EXPLOITED,
                f"{target.display_name} on compromised {source.display_name}",
                target.id,
            )


def detect(facts: TicketFacts) -> dict[Signal, list[EvidenceLink]]:
    """Every present signal with up to ``MAX_LINKS_PER_SIGNAL`` evidence links."""
    found = _Found()
    ticket = facts.ticket_id
    if facts.ticket_type is TicketType.INCIDENT:
        found.add(Signal.INCIDENT, "Incident ticket", ticket)
    if facts.priority in (Priority.HIGH, Priority.CRITICAL):
        found.add(Signal.PRIORITY_HIGH, f"Priority {facts.priority.value}", ticket)
    if facts.priority is Priority.CRITICAL:
        found.add(Signal.PRIORITY_CRITICAL, "Priority critical", ticket)
    if facts.classification is Classification.CID or any(is_cid(e) for e in facts.entities):
        found.add(Signal.CID_AFFECTED, "Client identifying data involved", ticket)
    if is_contained(facts):
        found.add(Signal.CONTAINED, "Incident contained", ticket)
    entities = shareable(facts)
    _entity_signals(found, entities)
    _edge_signals(found, facts, entities)
    return found.links


BREACH_SIGNAL_LABELS: dict[BreachSignal, str] = {
    BreachSignal.CONTROLLER_CH: "Controller in Switzerland (FADP)",
    BreachSignal.CONTROLLER_EU: "Controller in an EU member state (GDPR)",
    BreachSignal.PERSONAL_DATA_AFFECTED: "Personal data categories assessed",
    BreachSignal.SENSITIVE_DATA_AFFECTED: "Sensitive personal data assessed",
    BreachSignal.RISK_PRESENT: "Risk rating: a risk to the data subjects",
    BreachSignal.RISK_HIGH: "Risk rating: high risk to the data subjects",
    BreachSignal.SUBJECT_INFORMATION_NEEDED: "Data subjects to be informed",
}


def assessment_signals(
    controller_jurisdiction: Jurisdiction | None,
    *,
    data_categories: Iterable[str] = (),
    risk_rating: BreachRiskRating | None = None,
    subject_information: SubjectInformation | None = None,
    sensitive_categories: Iterable[str] = (),
) -> frozenset[BreachSignal]:
    """The one rule of the breach signals (ADR 0028 PD2), over plain values: the
    controller's, then those of the assessment. ``sensitive_categories``: what the active
    ``privacy`` version marks sensitive, on top of :data:`ALWAYS_SENSITIVE`. The privacy
    domain's ``method.breach_signals`` and :func:`breach_signals` both decide with it."""
    found: set[BreachSignal] = set()
    if controller_jurisdiction is Jurisdiction.CH:
        found.add(BreachSignal.CONTROLLER_CH)
    elif controller_jurisdiction in EU_MEMBER_STATES:
        found.add(BreachSignal.CONTROLLER_EU)
    categories = set(data_categories)
    if categories:
        found.add(BreachSignal.PERSONAL_DATA_AFFECTED)
    if categories & (ALWAYS_SENSITIVE | set(sensitive_categories)):
        found.add(BreachSignal.SENSITIVE_DATA_AFFECTED)
    if risk_rating in RISK_PRESENT:
        found.add(BreachSignal.RISK_PRESENT)
    if risk_rating is BreachRiskRating.HIGH:
        found.add(BreachSignal.RISK_HIGH)
    if subject_information is SubjectInformation.YES:
        found.add(BreachSignal.SUBJECT_INFORMATION_NEEDED)
    return frozenset(found)


def breach_signals(facts: BreachFacts, ticket_id: str) -> dict[BreachSignal, list[EvidenceLink]]:
    """The signals of a breach assessment (ADR 0028 PD2, PD5), each with the ticket as its
    evidence. The controller's signals hold before any assessment; the others need the
    current revision. A rating counts only once a person set it (``riskRating``)."""
    content = facts.assessment
    found = assessment_signals(
        facts.controller_jurisdiction,
        data_categories=() if content is None else content.data_categories,
        risk_rating=None if content is None else content.risk_rating,
        subject_information=None if content is None else content.subject_information_needed,
        sensitive_categories=facts.sensitive_categories,
    )
    return {
        signal: [EvidenceLink(label=label, ref=ticket_id)]
        for signal, label in BREACH_SIGNAL_LABELS.items()
        if signal in found
    }


def present_signals(facts: TicketFacts) -> dict[str, list[EvidenceLink]]:
    """Every present signal by name: the graph's (:func:`detect`) and, on a breach ticket,
    its assessment's (:func:`breach_signals`)."""
    found: dict[str, list[EvidenceLink]] = {s.value: links for s, links in detect(facts).items()}
    if facts.breach is not None:
        found |= {
            s.value: links for s, links in breach_signals(facts.breach, facts.ticket_id).items()
        }
    return found
