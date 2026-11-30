"""Rule matching as pure functions: coverage, overlap and path analysis.

Rules are evaluated like a FortiGate does: in policy order, the first enabled rule that
matches decides, and without a match the traffic is denied (implicit deny).
"""

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from vibesoar_api.firewall.fortigate import Network
from vibesoar_contracts.firewall import AddressObject, RuleAction, RuleSnapshot

type IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def networks(addresses: Iterable[AddressObject]) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(a.network) for a in addresses)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    policy_id: int
    source_zone: str | None
    destination_zone: str | None
    sources: tuple[Network, ...]
    destinations: tuple[Network, ...]
    ports: frozenset[int] | None
    action: RuleAction
    enabled: bool

    @classmethod
    def of(cls, rule_id: str, rule: RuleSnapshot) -> "Rule":
        return cls(
            rule_id=rule_id,
            policy_id=rule.policy_id,
            source_zone=rule.source_zone_id,
            destination_zone=rule.destination_zone_id,
            sources=networks(rule.source_addresses),
            destinations=networks(rule.destination_addresses),
            ports=None if rule.ports is None else frozenset(rule.ports),
            action=rule.action,
            enabled=rule.enabled,
        )

    @property
    def matches_nothing(self) -> bool:
        return (
            not self.enabled
            or not self.sources
            or not self.destinations
            or (self.ports is not None and not self.ports)
        )


def _subnet(inner: Network, outer: Network) -> bool:
    if inner.version != outer.version:
        return False
    if isinstance(inner, ipaddress.IPv4Network) and isinstance(outer, ipaddress.IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(inner, ipaddress.IPv6Network) and isinstance(outer, ipaddress.IPv6Network):
        return inner.subnet_of(outer)
    return False


def nets_cover(outer: Sequence[Network], inner: Sequence[Network]) -> bool:
    """Every network of ``inner`` lies inside one network of ``outer``."""
    return all(any(_subnet(i, o) for o in outer) for i in inner)


def nets_intersect(a: Sequence[Network], b: Sequence[Network]) -> bool:
    return any(x.version == y.version and x.overlaps(y) for x in a for y in b)


def contains(nets: Sequence[Network], address: IpAddress) -> bool:
    return any(address.version == n.version and address in n for n in nets)


def _zone_covers(outer: str | None, inner: str | None) -> bool:
    return outer is None or outer == inner


def _zones_meet(a: str | None, b: str | None) -> bool:
    return a is None or b is None or a == b


def _ports_cover(outer: frozenset[int] | None, inner: frozenset[int] | None) -> bool:
    if outer is None:
        return True
    return inner is not None and inner <= outer


def _ports_meet(a: frozenset[int] | None, b: frozenset[int] | None) -> bool:
    return a is None or b is None or bool(a & b)


def covers(outer: Rule, inner: Rule) -> bool:
    """``outer`` matches every packet ``inner`` matches."""
    if outer.matches_nothing or inner.matches_nothing:
        return False
    return (
        _zone_covers(outer.source_zone, inner.source_zone)
        and _zone_covers(outer.destination_zone, inner.destination_zone)
        and nets_cover(outer.sources, inner.sources)
        and nets_cover(outer.destinations, inner.destinations)
        and _ports_cover(outer.ports, inner.ports)
    )


def intersects(a: Rule, b: Rule) -> bool:
    """Some packet matches both rules."""
    if a.matches_nothing or b.matches_nothing:
        return False
    return (
        _zones_meet(a.source_zone, b.source_zone)
        and _zones_meet(a.destination_zone, b.destination_zone)
        and nets_intersect(a.sources, b.sources)
        and nets_intersect(a.destinations, b.destinations)
        and _ports_meet(a.ports, b.ports)
    )


def allows_flow(rule: Rule, source: IpAddress, destination: IpAddress, port: int) -> bool:
    """Would ``rule`` match this flow (zones are implied by the addresses)?"""
    if rule.matches_nothing:
        return False
    port_ok = rule.ports is None or port in rule.ports
    return port_ok and contains(rule.sources, source) and contains(rule.destinations, destination)


def matches_path(
    rule: Rule,
    source_zone: str,
    destination_zone: str,
    port: int,
    source_ip: IpAddress | None = None,
    destination_ip: IpAddress | None = None,
) -> bool:
    if rule.matches_nothing:
        return False
    if not _zone_covers(rule.source_zone, source_zone):
        return False
    if not _zone_covers(rule.destination_zone, destination_zone):
        return False
    if rule.ports is not None and port not in rule.ports:
        return False
    if source_ip is not None and not contains(rule.sources, source_ip):
        return False
    return destination_ip is None or contains(rule.destinations, destination_ip)


def in_order(rules: Iterable[Rule]) -> list[Rule]:
    return sorted(rules, key=lambda r: (r.policy_id, r.rule_id))


@dataclass(frozen=True)
class PathAnalysis:
    decided_by: Rule | None
    matching: list[Rule]

    @property
    def reachable(self) -> bool:
        return self.decided_by is not None and self.decided_by.action is RuleAction.ACCEPT


def analyse_path(
    rules: Iterable[Rule],
    source_zone: str,
    destination_zone: str,
    port: int,
    source_ip: IpAddress | None = None,
    destination_ip: IpAddress | None = None,
) -> PathAnalysis:
    """Can ``source_zone`` reach ``destination_zone`` on ``port``, and through which rule?"""
    matching = [
        r
        for r in in_order(rules)
        if matches_path(r, source_zone, destination_zone, port, source_ip, destination_ip)
    ]
    return PathAnalysis(decided_by=matching[0] if matching else None, matching=matching)


def representative_host(network: Network) -> IpAddress:
    """An address inside ``network`` for verification probes."""
    if network.num_addresses <= 2:
        return network.network_address
    return network.network_address + 1
