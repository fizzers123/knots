"""Effective firewall rules with provenance on a ticket's device paths (GP-001, decision G1).

The network section finds, for each device of a ticket, its paths through the firewall and
the rule that let each path through (``paths[].ruleId``, the *effective* rule). A rule that
was created by a request ticket (``rules[].provenanceLink.requestTicketId``) is part of the
story "why could this happen?": the pipeline writes one system note per newly found such
rule on the ticket, with ``entityRef`` = the rule ("SMB to FS-ZH01 allowed by rule #88,
created by FW-REQ-31402"). That reference is what links the incident to the request ticket
(``vibesoar_api.tickets.service.provenance_links``) and what lists the rule's hosts in the
ticket's affected hosts (``vibesoar_api.inventory.service.ticket_host_ids``).

Pure: reads the section data only, never a product or the database.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from vibesoar_contracts.base import JsonValue

MAX_NOTES_PER_RUN = 10
"""At most this many rule notes per enrichment run, so a noisy device cannot flood a feed."""
MAX_DESTINATIONS = 3
"""Destinations named in one note; the rest is counted ("and 2 more")."""
_ACCEPT = frozenset({"accept", "allow", "permit"})
_ANY = frozenset({"all", "any"})
_RULE_ID = re.compile(r"^firewall_rule:[^\s/]{1,236}$")


@dataclass(frozen=True)
class RuleFinding:
    """One effective rule with provenance, as the network section saw it."""

    rule_id: str
    """``firewall_rule:<firewall>-<policy id>``, the note's ``entityRef``."""
    request_ticket_id: str
    policy_id: int | None
    services: tuple[str, ...]
    destinations: tuple[str, ...]
    allows: bool

    def text(self) -> str:
        """The note's object: "SMB to FS-ZH01 allowed by rule #88, created by FW-REQ-31402"."""
        what = "/".join(self.services) or "Traffic"
        shown = list(self.destinations[:MAX_DESTINATIONS])
        hidden = len(self.destinations) - len(shown)
        where = ", ".join(shown) if shown else "its destination"
        if hidden > 0:
            where += f" and {hidden} more"
        rule = f"rule #{self.policy_id}" if self.policy_id is not None else self.rule_id
        decided = "allowed" if self.allows else "blocked"
        return f"{what} to {where} {decided} by {rule}, created by {self.request_ticket_id}"


def _text(value: JsonValue | None) -> str | None:
    return value if isinstance(value, str) and value else None


def _int(value: JsonValue | None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _dicts(value: JsonValue | None) -> list[Mapping[str, JsonValue]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _names(value: JsonValue | None) -> list[str]:
    if not isinstance(value, list):
        return []
    return [name for item in value if (name := _text(item)) is not None]


def _destinations(rule: Mapping[str, JsonValue], paths: list[Mapping[str, JsonValue]]) -> list[str]:
    """The rule's destination objects (``FS-ZH01``) or, for a rule to "all", the
    addresses the device actually reached through it."""
    named = [name for name in _names(rule.get("destinations")) if name.lower() not in _ANY]
    if named:
        return list(dict.fromkeys(named))
    reached = (_text(path.get("dstIp")) for path in paths)
    return list(dict.fromkeys(ip for ip in reached if ip is not None))


def effective_rules(data: Mapping[str, JsonValue]) -> list[RuleFinding]:
    """The rules with a request ticket that are effective on at least one device path, in
    the section's order (by policy id), at most ``MAX_NOTES_PER_RUN``. A rule that only
    matches a path (another rule decided it) or has no request ticket (orphaned) is left
    out, and so is anything malformed."""
    paths = _dicts(data.get("paths"))
    effective: dict[str, list[Mapping[str, JsonValue]]] = {}
    for path in paths:
        rule_id = _text(path.get("ruleId"))
        if rule_id is not None:
            effective.setdefault(rule_id, []).append(path)
    findings: list[RuleFinding] = []
    for rule in _dicts(data.get("rules")):
        rule_id = _text(rule.get("entityId"))
        if rule_id is None or rule_id not in effective or rule.get("orphaned") is True:
            continue
        if normalise_rule(rule_id) is None:
            continue
        link = rule.get("provenanceLink")
        request = _text(link.get("requestTicketId")) if isinstance(link, dict) else None
        if request is None:
            continue
        findings.append(
            RuleFinding(
                rule_id=rule_id,
                request_ticket_id=request,
                policy_id=_int(rule.get("policyId")),
                services=tuple(dict.fromkeys(_names(rule.get("services")))),
                destinations=tuple(_destinations(rule, effective[rule_id])),
                allows=(_text(rule.get("action")) or "accept").lower() in _ACCEPT,
            )
        )
        if len(findings) >= MAX_NOTES_PER_RUN:
            break
    return findings


def normalise_rule(rule_id: str) -> str | None:
    """``rule_id`` if it is a well-formed ``firewall_rule:`` entity id (the contracts'
    ``EntityId`` shape), else ``None``."""
    return rule_id if _RULE_ID.match(rule_id) else None
