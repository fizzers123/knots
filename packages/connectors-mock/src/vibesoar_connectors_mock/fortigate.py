"""Fortinet FortiGate fw-zh-01: policies with hit counts and provenance, objects, traffic."""

import ipaddress
from datetime import datetime
from typing import Literal

from vibesoar_connector_sdk import (
    InventoryItem,
    PermanentConnectorError,
    SecretsProvider,
)
from vibesoar_connector_sdk.kinds import firewall
from vibesoar_connector_sdk.kinds.firewall import (
    BlockIpParams,
    MatchQuery,
    NoQuery,
    PushObjectParams,
    RuleQuery,
    TrafficQuery,
    UpdatePolicyParams,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    utcnow,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability

BLOCKLIST_GROUP = "VS-Blocklist"
PROTECTED_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
)
"""Internal ranges. Blocking them would cut off the bank itself."""


def _address(name: str, subnet: str, comment: str) -> Payload:
    return {"name": name, "type": "ipmask", "subnet": subnet, "comment": comment}


def _policy(
    policy_id: int,
    name: str,
    src_zone: str,
    dst_zone: str,
    src: list[str],
    dst: list[str],
    services: list[str],
    action: str,
    comments: str,
    provenance: Payload,
) -> Payload:
    return {
        "policyid": policy_id,
        "name": name,
        "srcintf": [{"name": src_zone}],
        "dstintf": [{"name": dst_zone}],
        "srcaddr": [{"name": s} for s in src],
        "dstaddr": [{"name": d} for d in dst],
        "service": [{"name": s} for s in services],
        "action": action,
        "status": "enable",
        "logtraffic": "all",
        "comments": comments,
        "provenance": provenance,
    }


SERVICES: dict[str, set[int]] = {
    "SMB": {445},
    "HTTPS": {443},
    "HTTP": {80},
    "PROXY": {8080},
    "RDP": {3389},
    "DNS": {53},
}


class FortiGateMock(MockConnector):
    connector_id = "fortigate"
    product = "Fortinet FortiGate"
    capabilities = (Capability.FIREWALL_POLICY,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.addresses: dict[str, Payload] = {
            "Office-Clients-Net": _address("Office-Clients-Net", "192.0.2.0/24", "ZH office"),
            "Srv-Finance-Net": _address("Srv-Finance-Net", "198.51.100.16/28", "Finance srv"),
            "FS-ZH01": _address("FS-ZH01", f"{demo.FILE_SERVER_IP}/32", "Finance file server"),
            "Proxy-ZH": _address("Proxy-ZH", f"{demo.PROXY_IP}/32", "Web proxy"),
            "all": _address("all", "0.0.0.0/0", "any"),
        }
        self.groups: dict[str, list[str]] = {BLOCKLIST_GROUP: []}
        self.zone_networks: dict[str, str] = {
            demo.ZONE_OFFICE: "192.0.2.0/24",
            demo.ZONE_FINANCE: "198.51.100.16/28",
            demo.ZONE_DMZ: "198.51.100.0/28",
            demo.ZONE_INTERNET: "0.0.0.0/0",
        }
        no_request: Payload = {
            "requestTicketId": None,
            "businessOwnerId": None,
            "technicalOwnerGroupId": "network-security",
            "reason": "Baseline policy",
        }
        self.policies: dict[str, Payload] = {
            "firewall_rule:fw-zh-01-2": _policy(
                2,
                "Block-VS-Blocklist",
                "any",
                "any",
                ["all"],
                [BLOCKLIST_GROUP],
                ["ALL"],
                "deny",
                "IOC blocks pushed by KNOTS",
                no_request,
            ),
            demo.RULE_12: _policy(
                12,
                "Office-Clients-to-Proxy",
                "Office-Clients",
                "DMZ-Proxy",
                ["Office-Clients-Net"],
                ["Proxy-ZH"],
                ["PROXY"],
                "accept",
                "Web access only through the proxy",
                no_request,
            ),
            demo.RULE_40: _policy(
                40,
                "Proxy-to-Internet",
                "DMZ-Proxy",
                "Internet",
                ["Proxy-ZH"],
                ["all"],
                ["HTTP", "HTTPS"],
                "accept",
                "Proxy egress",
                no_request,
            ),
            demo.RULE_88: _policy(
                88,
                "Office-Clients-to-Srv-Finance-SMB",
                "Office-Clients",
                "Srv-Finance",
                ["Office-Clients-Net"],
                ["FS-ZH01"],
                ["SMB"],
                "accept",
                f"{demo.FIREWALL_REQUEST_ID}: Finance only. Opened to all clients until FSSO "
                "is live.",
                {
                    "requestTicketId": demo.FIREWALL_REQUEST_ID,
                    "businessOwnerId": "rhuber",
                    "technicalOwnerGroupId": "network-security",
                    "reason": demo.RULE_88_REASON,
                    "createdAt": iso(demo.RULE_88_CREATED),
                    "createdBy": "msteiner",
                    "intendedSource": "GG-ZH-Finance (FSSO)",
                    "actualSource": "Office-Clients-Net (all clients)",
                },
            ),
        }
        self.zones: dict[str, str] = {
            demo.RULE_12: demo.ZONE_OFFICE,
            demo.RULE_40: demo.ZONE_DMZ,
            demo.RULE_88: demo.ZONE_OFFICE,
        }
        self.hits: dict[str, int] = {
            "firewall_rule:fw-zh-01-2": 0,
            demo.RULE_12: 1_284_331,
            demo.RULE_40: 9_874_102,
            demo.RULE_88: 48_917,
        }
        self.last_hit: dict[str, str] = {}
        self.traffic: list[Payload] = []
        self.policy_updates = 0

        self._add_action(
            self._kind_spec(firewall.PUSH_OBJECT),
            PushObjectParams,
            self._push_object,
        )
        self._add_action(
            self._kind_spec(firewall.UPDATE_POLICY),
            UpdatePolicyParams,
            self._update_policy,
        )
        self._add_action(
            self._kind_spec(firewall.BLOCK_IP),
            BlockIpParams,
            self._block_ip,
        )
        self._add_query("policy", RuleQuery, self._q_policy)
        self._add_query("policies_matching", MatchQuery, self._q_matching)
        self._add_query("traffic_log", TrafficQuery, self._q_traffic)
        self._add_query("address_objects", NoQuery, self._q_addresses)

    def _render(self, rule_id: str) -> Payload:
        policy = dict(self.policies[rule_id])
        policy["hitCount"] = self.hits[rule_id]
        policy["lastHit"] = self.last_hit.get(rule_id)
        policy["firewall"] = demo.FIREWALL_NAME
        return policy

    def _inventory(self) -> list[InventoryItem]:
        items = [
            inventory_item(
                rule_id, f"{demo.FIREWALL_NAME} #{policy['policyid']}", self._render(rule_id)
            )
            for rule_id, policy in self.policies.items()
        ]
        names = {
            demo.ZONE_OFFICE: "Office-Clients",
            demo.ZONE_FINANCE: "Srv-Finance",
            demo.ZONE_DMZ: "DMZ-Proxy",
            demo.ZONE_INTERNET: "Internet",
        }
        items.extend(
            inventory_item(zone, names[zone], {"network": network, "firewall": demo.FIREWALL_NAME})
            for zone, network in self.zone_networks.items()
        )
        return items

    def _state(self) -> Payload:
        groups: Payload = {k: list(v) for k, v in self.groups.items()}
        policies: Payload = {k: dict(v) for k, v in self.policies.items()}
        return {
            "addresses": dict(self.addresses),
            "groups": groups,
            "hits": dict(self.hits),
            "policies": policies,
        }

    def _members(self, name: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        if name in self.groups:
            return [n for member in self.groups[name] for n in self._members(member)]
        address = self.addresses.get(name)
        if address is None or address["type"] != "ipmask":
            return []
        return [ipaddress.ip_network(str(address["subnet"]))]

    def _matches(self, rule_id: str, src: str, dst: str, port: int | None) -> bool:
        policy = self.policies[rule_id]
        src_ip, dst_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)

        def names(key: str) -> list[str]:
            value = policy[key]
            if not isinstance(value, list):
                return []
            return [str(item["name"]) for item in value if isinstance(item, dict)]

        src_ok = any(src_ip in n for name in names("srcaddr") for n in self._members(name))
        dst_ok = any(dst_ip in n for name in names("dstaddr") for n in self._members(name))
        services = names("service")
        port_ok = (
            port is None
            or "ALL" in services
            or any(port in SERVICES.get(service, set()) for service in services)
        )
        return src_ok and dst_ok and port_ok

    def _push_object(self, params: PushObjectParams, dry_run: bool) -> ActionOutcome:
        if params.address_group is not None and params.address_group not in self.groups:
            raise self._not_found(f"address group {params.address_group}")
        if params.type == "ipmask":
            obj: Payload = _address(params.name, params.value, params.comment)
        else:
            obj = {
                "name": params.name,
                "type": "fqdn",
                "fqdn": params.value,
                "comment": params.comment,
            }
        verb = "update" if params.name in self.addresses else "create"
        if dry_run:
            return ActionOutcome(f"would {verb} address {params.name}", {"object": obj})
        self.addresses[params.name] = obj
        if (
            params.address_group is not None
            and params.name not in self.groups[params.address_group]
        ):
            self.groups[params.address_group].append(params.name)
        result: Payload = {
            "http_method": "POST" if verb == "create" else "PUT",
            "revision": f"rev-{len(self.addresses):04d}",
            "status": "success",
            "http_status": 200,
            "vdom": "root",
            "object": obj,
            "addressGroup": params.address_group,
        }
        return ActionOutcome(f"address {params.name} {verb}d", result)

    def _update_policy(self, params: UpdatePolicyParams, dry_run: bool) -> ActionOutcome:
        rule_id = f"firewall_rule:fw-zh-01-{params.policy_id}"
        if rule_id not in self.policies:
            raise self._not_found(f"policy {params.policy_id}")
        names = [*(params.srcaddr or []), *(params.dstaddr or [])]
        unknown = [n for n in names if n not in self.addresses and n not in self.groups]
        preview_may_name_objects_an_earlier_step_creates = dry_run
        if unknown and not preview_may_name_objects_an_earlier_step_creates:
            raise self._not_found(f"address {unknown[0]}")
        changes: Payload = {}
        if params.srcaddr is not None:
            changes["srcaddr"] = [{"name": n} for n in params.srcaddr]
        if params.dstaddr is not None:
            changes["dstaddr"] = [{"name": n} for n in params.dstaddr]
        if params.service is not None:
            changes["service"] = [{"name": n} for n in params.service]
        if params.status is not None:
            changes["status"] = params.status
        if dry_run:
            return ActionOutcome(f"would update policy {params.policy_id}", {"changes": changes})
        self.policies[rule_id] = {**self.policies[rule_id], **changes}
        self.policy_updates += 1
        revision: JsonValue = f"rev-p{params.policy_id}-{self.policy_updates:04d}"
        return ActionOutcome(
            f"policy {params.policy_id} updated",
            {"status": "success", "http_method": "PUT", "revision": revision},
        )

    def _block_ip(self, params: BlockIpParams, dry_run: bool) -> ActionOutcome:
        for address in params.ip_addresses:
            if any(address in network for network in PROTECTED_NETWORKS):
                msg = f"HTTP 403 Forbidden: {address} is an internal address"
                raise PermanentConnectorError(msg)
        names = [f"VS-Block-{address}" for address in params.ip_addresses]
        if dry_run:
            return ActionOutcome(
                f"would add {len(names)} address(es) to {BLOCKLIST_GROUP}",
                {"objects": list(names)},
            )
        for name, address in zip(names, params.ip_addresses, strict=True):
            self.addresses[name] = _address(name, f"{address}/32", params.comment)
            if name not in self.groups[BLOCKLIST_GROUP]:
                self.groups[BLOCKLIST_GROUP].append(name)
        members: list[JsonValue] = list(self.groups[BLOCKLIST_GROUP])
        return ActionOutcome(
            f"{len(names)} address(es) blocked by policy 2",
            {"status": "success", "addressGroup": BLOCKLIST_GROUP, "members": members},
        )

    def _q_policy(self, params: RuleQuery) -> list[Payload]:
        if params.rule_id not in self.policies:
            raise self._not_found(f"policy {params.rule_id}")
        return [self._render(params.rule_id)]

    def _q_matching(self, params: MatchQuery) -> list[Payload]:
        ordered = sorted(self.policies, key=lambda r: int(str(self.policies[r]["policyid"])))
        return [
            {"entityId": rule_id, **self._render(rule_id)}
            for rule_id in ordered
            if self._matches(rule_id, str(params.src_ip), str(params.dst_ip), params.port)
        ]

    def _q_traffic(self, params: TrafficQuery) -> list[Payload]:
        rows = self.traffic
        if params.src_ip is not None:
            rows = [row for row in rows if row["srcip"] == str(params.src_ip)]
        if params.dst_ip is not None:
            rows = [row for row in rows if row["dstip"] == str(params.dst_ip)]
        return rows[-params.limit :]

    def _q_addresses(self, _params: NoQuery) -> list[Payload]:
        return [
            {**obj, "memberOf": [g for g, members in self.groups.items() if name in members]}
            for name, obj in self.addresses.items()
        ]

    def add_address(self, name: str, subnet: str, comment: str) -> bool:
        """Add an address object (a story's network). ``False`` if the same one exists."""
        ipaddress.ip_network(subnet, strict=True)
        known = self.addresses.get(name)
        if known is not None:
            if known.get("subnet") != subnet:
                msg = f"address {name} already exists with another subnet"
                raise ValueError(msg)
            return False
        self.addresses[name] = _address(name, subnet, comment)
        return True

    def add_policy(
        self,
        policy_id: int,
        *,
        name: str,
        src_zone: str,
        dst_zone: str,
        sources: list[str],
        destinations: list[str],
        services: list[str],
        action: Literal["accept", "deny"],
        comments: str,
        provenance: Payload,
        zone_id: str | None = None,
        status: Literal["enable", "disable"] = "enable",
        hit_count: int = 0,
    ) -> bool:
        """Add a policy to fw-zh-01 (a story's rule). ``False`` if it already exists with
        the same name; another policy under the same id is refused."""
        rule_id = f"firewall_rule:fw-zh-01-{policy_id}"
        known = self.policies.get(rule_id)
        if known is not None:
            if known["name"] != name:
                msg = f"policy {policy_id} already exists as {known['name']}"
                raise ValueError(msg)
            return False
        unknown = [n for n in (*sources, *destinations) if n not in self.addresses]
        unknown = [n for n in unknown if n not in self.groups]
        if unknown:
            raise self._not_found(f"address {unknown[0]}")
        policy = _policy(
            policy_id,
            name,
            src_zone,
            dst_zone,
            sources,
            destinations,
            services,
            action,
            comments,
            dict(provenance),
        )
        policy["status"] = status
        self.policies[rule_id] = policy
        self.hits[rule_id] = hit_count
        if zone_id is not None:
            self.zones[rule_id] = zone_id
        return True

    def log_traffic(
        self,
        event_id: str,
        at: datetime,
        rule_id: str,
        src: tuple[str, str],
        dst: tuple[str, str],
        port: int,
        app: str,
        sent_bytes: int,
    ) -> None:
        """``src`` and ``dst`` are (entity id of the device or IP, ip address)."""
        if rule_id not in self.policies:
            raise self._not_found(f"policy {rule_id}")
        self.hits[rule_id] += 1
        self.last_hit[rule_id] = iso(at)
        row: Payload = {
            "date": at.date().isoformat(),
            "time": at.time().isoformat(timespec="seconds"),
            "devname": demo.FIREWALL_NAME,
            "type": "traffic",
            "subtype": "forward",
            "srcip": src[1],
            "dstip": dst[1],
            "dstport": port,
            "proto": 6,
            "app": app,
            "policyid": self.policies[rule_id]["policyid"],
            "action": "accept" if self.policies[rule_id]["action"] == "accept" else "deny",
            "sentbyte": sent_bytes,
        }
        self.traffic.append(row)
        entities = [src[0], dst[0], rule_id]
        self.emit(event_id, "traffic", at, entities, row)
