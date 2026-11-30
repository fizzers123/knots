"""The preview of a proposed rule change (FT-010): what it would do, before it exists.

``POST /firewall/changes/preview`` takes the body of ``createFirewallChange`` and answers
what the proposal would change, with nothing created, queued or written:

- **the rule as proposed**, through the same rules as the proposal (``changes.proposed_rule``:
  a narrowing must narrow, a modification names known services);
- **the risk** by KNOTS' reference check (``risk.assess``: widening, shadowing, overlap and
  conflicts with the other rules of the same firewall the caller may see, and the usage of
  the last 90 days from the traffic log). The binding assessment is the decision flow's,
  requested when the proposal is submitted (``assessment``); the preview informs the
  proposer only;
- **paths**: for each source the rule names today or would name, a probe to the rule's
  first destination on its first port, analysed before and after the change (first
  match wins, otherwise implicit deny);
- **the rules it touches** with their provenance: the changed rule first, then every rule
  a finding or a probe names. The provenance is masked for the caller like every rule
  answer of this module (:func:`rule_provenances`, AN-113).

Who may preview: whoever may propose (the worker of the source ticket). An unreadable
traffic log never fails the preview: the usage is incomplete and the risk ``high``.
"""

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Final

from sqlalchemy import ColumnElement
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.entities.masking import load_tickets, reason_masked
from vibesoar_api.firewall import changes, common, store
from vibesoar_api.firewall.assessment import firewall_of
from vibesoar_api.firewall.fortigate import Network
from vibesoar_api.firewall.gateway import FirewallGateway
from vibesoar_api.firewall.record_masking import masked_next_reviews
from vibesoar_api.firewall.risk import assess
from vibesoar_api.firewall.rulebase import (
    PathAnalysis,
    Rule,
    analyse_path,
    contains,
    networks,
    representative_host,
)
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, require_readable
from vibesoar_contracts.firewall import (
    FirewallChangeCreate,
    FirewallChangePreview,
    PathResult,
    PreviewPath,
    RuleProvenance,
    RuleProvenanceMaskedField,
    RuleSnapshot,
    TouchedRule,
)
from vibesoar_policy import CID_MASK, Action

MAX_PROBES: Final = 5
"""Probes per side (today's sources, the proposed ones): at most ten paths."""
MAX_TOUCHED: Final = 21
ANY_ZONE: Final = "zone:any"
"""The zone a probe names when the rule matches every zone."""
DEFAULT_PORT: Final = 443
"""The probe's port when the rule matches every port."""


def path_result(analysis: PathAnalysis) -> PathResult:
    decided = analysis.decided_by
    return PathResult(
        reachable=analysis.reachable,
        rule_id=None if decided is None else decided.rule_id,
        action=None if decided is None else decided.action,
        matching_rule_ids=[r.rule_id for r in analysis.matching],
    )


def _sources(current: RuleSnapshot, proposed: RuleSnapshot) -> list[Network]:
    today = list(networks(current.source_addresses))[:MAX_PROBES]
    after = [n for n in networks(proposed.source_addresses) if n not in today][:MAX_PROBES]
    return [*today, *after]


def probes(
    rule_id: str,
    current: RuleSnapshot,
    proposed: RuleSnapshot,
    others: Sequence[Rule],
) -> list[PreviewPath]:
    """Each source before and after the change, to one destination on one port."""
    destinations = networks(proposed.destination_addresses or current.destination_addresses)
    if not destinations:
        return []
    destination = representative_host(destinations[0])
    ports = proposed.ports or current.ports
    port = min(ports) if ports else DEFAULT_PORT
    source_zone = proposed.source_zone_id or current.source_zone_id or ANY_ZONE
    destination_zone = proposed.destination_zone_id or current.destination_zone_id or ANY_ZONE
    before_rules = [*others, Rule.of(rule_id, current)]
    after_rules = [*others, Rule.of(rule_id, proposed)]
    kept_sources = networks(proposed.source_addresses)
    paths: list[PreviewPath] = []
    for network in _sources(current, proposed):
        source = representative_host(network)
        before = analyse_path(
            before_rules, source_zone, destination_zone, port, source, destination
        )
        after = analyse_path(after_rules, source_zone, destination_zone, port, source, destination)
        paths.append(
            PreviewPath(
                source_ip=str(source),
                destination_ip=str(destination),
                port=port,
                kept=proposed.enabled and contains(kept_sources, source),
                before=path_result(before),
                after=path_result(after),
            )
        )
    return paths


def _masked(
    provenance: RuleProvenance,
    requests: Mapping[str, LoadedTicket],
    review_withheld: bool,
    principal: Principal,
) -> RuleProvenance:
    """``provenance`` with what the caller has no need to know replaced (AN-113), as
    ``getEntityProvenance`` replaces it (AN-109): the reason keeps the marker where the
    request ticket masks its description or does not load for the caller; the next review
    is withheld where a recertification with masked dates set it. An empty reason and the
    reason of an orphaned rule are left as they are."""
    request = provenance.request_ticket_id
    reason_withheld = (
        bool(provenance.reason)
        and request is not None
        and reason_masked(principal, requests.get(request))
    )
    names = [
        *([RuleProvenanceMaskedField.REASON] if reason_withheld else []),
        *([RuleProvenanceMaskedField.NEXT_REVIEW_AT] if review_withheld else []),
    ]
    return provenance.model_copy(
        update={
            "reason": CID_MASK if reason_withheld else provenance.reason,
            "next_review_at": None if review_withheld else provenance.next_review_at,
            "masked_fields": names,
        }
    )


async def rule_provenances(
    session: AsyncSession,
    principal: Principal,
    items: Sequence[store.StoredRule],
    now: datetime,
) -> dict[str, RuleProvenance | None]:
    """Each rule's provenance, masked for ``principal`` (NFR-07, AN-113). The request
    tickets load in one batch and the recertifications behind the next reviews in one more
    (:func:`record_masking.masked_next_reviews`), under the caller's row level security
    (the session's), so the statement count does not grow with the number of rules."""
    stored = {item.rule_id: item.provenance_model() for item in items}
    present = {rule_id: p for rule_id, p in stored.items() if p is not None}
    reviews = {
        rule_id: p.next_review_at for rule_id, p in present.items() if p.next_review_at is not None
    }
    withheld = await masked_next_reviews(session, principal, reviews, now)
    requests = await load_tickets(
        session,
        [
            p.request_ticket_id
            for p in present.values()
            if p.request_ticket_id is not None and p.reason
        ],
        now,
    )
    return {
        rule_id: None if p is None else _masked(p, requests, rule_id in withheld, principal)
        for rule_id, p in stored.items()
    }


def _touched(item: store.StoredRule, provenance: RuleProvenance | None) -> TouchedRule:
    return TouchedRule(
        rule_id=item.rule_id,
        display_name=item.entity.display_name,
        policy_id=item.snapshot.policy_id,
        action=item.snapshot.action,
        enabled=item.snapshot.enabled,
        orphaned=provenance is None or provenance.request_ticket_id is None,
        provenance=provenance,
    )


async def preview(
    session: AsyncSession,
    principal: Principal,
    gateway: FirewallGateway,
    body: FirewallChangeCreate,
    now: datetime,
    visible: ColumnElement[bool],
) -> FirewallChangePreview:
    source = await require_readable(session, principal, body.source_ticket_id, now)
    authorize(principal, Action.TICKET_UPDATE, source.resource)
    stored = await store.load_rule(session, body.rule_id, visible)
    if stored is None:
        raise common.invalid("ruleId", "Unknown firewall rule")
    current = stored.snapshot
    proposed = changes.proposed_rule(current, body)
    firewall = firewall_of(stored.rule_id)
    rules = {
        r.rule_id: r
        for r in await store.load_rules(session, visible)
        if r.rule_id != stored.rule_id and firewall_of(r.rule_id) == firewall
    }
    others = [r.rule for r in rules.values()]
    risk = assess(
        body.kind,
        stored.rule,
        Rule.of(stored.rule_id, proposed),
        others,
        await changes.traffic_flows(gateway),
        now,
    )
    paths = probes(stored.rule_id, current, proposed, others)
    named = [f.rule_id for f in risk.findings if f.rule_id is not None]
    for path in paths:
        named += [*path.before.matching_rule_ids, *path.after.matching_rule_ids]
    selected = [stored]
    for rule_id in dict.fromkeys(named):
        if rule_id in rules and len(selected) < MAX_TOUCHED:
            selected.append(rules[rule_id])
    provenances = await rule_provenances(session, principal, selected, now)
    touched = [_touched(item, provenances[item.rule_id]) for item in selected]
    return FirewallChangePreview(
        rule_id=stored.rule_id,
        kind=body.kind,
        current=current,
        proposed=proposed,
        risk=risk,
        paths=paths,
        touched_rules=touched,
    )
