"""Fortinet FortiNAC: where a device is connected (switch port, VLAN, zone) and quarantine."""

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import nac
from vibesoar_connector_sdk.kinds.nac import (
    HostQuery,
    NacDeviceParams,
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
from vibesoar_contracts.enums import Capability

QUARANTINE_VLAN = 999


def _host(
    name: str, ip: str, mac: str, switch: str, port: str, vlan: int, user: str | None
) -> Payload:
    return {
        "hostName": name,
        "ipAddress": ip,
        "macAddress": mac,
        "switch": switch,
        "port": port,
        "vlan": vlan,
        "registeredUser": user,
        "posture": "Compliant",
        "role": "Corporate-Client" if user else "Server",
        "connectionType": "wired",
    }


ZONES_BY_VLAN = {
    120: demo.ZONE_OFFICE,
    310: demo.ZONE_FINANCE,
    QUARANTINE_VLAN: demo.ZONE_QUARANTINE,
}


class FortiNacMock(MockConnector):
    connector_id = "fortinac"
    product = "Fortinet FortiNAC"
    capabilities = (Capability.FIREWALL_POLICY,)
    zones_by_vlan: dict[int, str]
    """VLAN -> zone entity id; ``add_host`` may add a zone for a new VLAN."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.hosts: dict[str, Payload] = {
            demo.LAPTOP: _host(
                demo.LAPTOP_NAME,
                demo.LAPTOP_IP,
                demo.LAPTOP_MAC,
                "SW-ZH-3F-02",
                "Gi1/0/17",
                120,
                "jmeier",
            ),
            demo.LAPTOP_2: _host(
                demo.LAPTOP_2_NAME,
                demo.LAPTOP_2_IP,
                demo.LAPTOP_2_MAC,
                "SW-ZH-4F-01",
                "Gi1/0/05",
                120,
                "msteiner",
            ),
            demo.FILE_SERVER: _host(
                demo.FILE_SERVER_NAME,
                demo.FILE_SERVER_IP,
                "00:00:5E:00:53:40",
                "SW-ZH-DC-01",
                "Te1/0/12",
                310,
                None,
            ),
        }
        self.original_vlan: dict[str, int] = {}
        self.last_seen: dict[str, str] = {}
        self.zones_by_vlan = dict(ZONES_BY_VLAN)

        self._add_action(
            self._kind_spec(nac.QUARANTINE),
            NacDeviceParams,
            self._quarantine,
        )
        self._add_action(
            self._kind_spec(nac.RELEASE),
            NacDeviceParams,
            self._release,
        )
        self._add_query("host", HostQuery, self._q_host)

    def _render(self, device: str) -> Payload:
        host = dict(self.hosts[device])
        vlan = host["vlan"]
        host["zoneId"] = self.zones_by_vlan.get(vlan if isinstance(vlan, int) else -1)
        host["quarantined"] = device in self.original_vlan
        host["lastSeen"] = self.last_seen.get(device)
        return host

    def _inventory(self) -> list[InventoryItem]:
        items = [
            inventory_item(device, str(host["hostName"]), self._render(device))
            for device, host in self.hosts.items()
        ]
        items.append(inventory_item(demo.ZONE_QUARANTINE, "Quarantine", {"vlan": QUARANTINE_VLAN}))
        return items

    def _state(self) -> Payload:
        return {
            "vlans": {d: h["vlan"] for d, h in self.hosts.items()},
            "original": dict(self.original_vlan),
        }

    def _require(self, devices: list[str]) -> None:
        for device in devices:
            if device not in self.hosts:
                raise self._not_found(f"host {device}")

    def _quarantine(self, params: NacDeviceParams, dry_run: bool) -> ActionOutcome:
        self._require(params.device_ids)
        todo = [d for d in params.device_ids if d not in self.original_vlan]
        if dry_run:
            return ActionOutcome(
                f"would move {len(todo)} host(s) to VLAN {QUARANTINE_VLAN}",
                {"wouldQuarantine": list(todo)},
            )
        at = self._now()
        for device in todo:
            vlan = self.hosts[device]["vlan"]
            self.original_vlan[device] = vlan if isinstance(vlan, int) else 0
            self.hosts[device]["vlan"] = QUARANTINE_VLAN
            self.emit(
                self._next_event_id("nac"),
                "host.quarantined",
                at,
                [device],
                {
                    "hostName": self.hosts[device]["hostName"],
                    "vlan": QUARANTINE_VLAN,
                    "reason": params.reason,
                    "time": iso(at),
                },
            )
        return ActionOutcome(f"{len(todo)} host(s) quarantined", {"vlan": QUARANTINE_VLAN})

    def _release(self, params: NacDeviceParams, dry_run: bool) -> ActionOutcome:
        self._require(params.device_ids)
        todo = [d for d in params.device_ids if d in self.original_vlan]
        if dry_run:
            return ActionOutcome(f"would release {len(todo)} host(s)")
        for device in todo:
            self.hosts[device]["vlan"] = self.original_vlan.pop(device)
        return ActionOutcome(f"{len(todo)} host(s) released")

    def _q_host(self, params: HostQuery) -> list[Payload]:
        if params.device_id is not None:
            self._require([params.device_id])
            return [self._render(params.device_id)]
        return [
            self._render(device)
            for device, host in self.hosts.items()
            if host["ipAddress"] == str(params.ip)
        ]

    def add_host(
        self,
        device: str,
        *,
        name: str,
        ip: str,
        mac: str,
        switch: str,
        port: str,
        vlan: int,
        user: str | None = None,
        zone_id: str | None = None,
        connection_type: str = "wired",
        posture: str = "Compliant",
    ) -> bool:
        """Register a host the NAC has seen (a story's device). Returns ``False`` if it is
        already known; a VLAN that already maps to another zone is refused."""
        if zone_id is not None:
            known = self.zones_by_vlan.get(vlan)
            if known is not None and known != zone_id:
                msg = f"VLAN {vlan} already belongs to {known}"
                raise ValueError(msg)
            self.zones_by_vlan[vlan] = zone_id
        if device in self.hosts:
            return False
        host = _host(name, ip, mac, switch, port, vlan, user)
        host["connectionType"] = connection_type
        host["posture"] = posture
        self.hosts[device] = host
        return True

    def mark_seen(self, device: str, at_iso: str) -> None:
        self._require([device])
        self.last_seen[device] = at_iso
