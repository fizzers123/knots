"""Microsoft Defender for Endpoint: machines, alerts, timeline, machine actions, indicators."""

from datetime import datetime, timedelta

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import endpoint
from vibesoar_connector_sdk.kinds.endpoint import (
    BlockIocParams,
    DeviceQuery,
    IsolateParams,
    LiveResponseParams,
    NoQuery,
    OptionalDeviceQuery,
    ReleaseParams,
    TimelineQuery,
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

OS_VERSIONS = {
    "Windows11": "10.0.22631",
    "WindowsServer2022": "10.0.20348",
    "WindowsServer2012R2": "6.3.9600",
    "Linux": "9.4",
}


def _machine(
    machine_id: str,
    name: str,
    ip: str,
    os_platform: str,
    group: str,
    user: str | None,
    *,
    domain: str = demo.AD_DOMAIN,
    tags: tuple[str, ...] = ("ZH",),
) -> Payload:
    logged_on: list[JsonValue] = (
        [{"accountName": user, "domainName": demo.NETBIOS}] if user is not None else []
    )
    return {
        "id": machine_id,
        "computerDnsName": f"{name.lower()}.{domain}",
        "osPlatform": os_platform,
        "osVersion": OS_VERSIONS.get(os_platform, "10.0.20348"),
        "lastIpAddress": ip,
        "lastExternalIpAddress": demo.PROXY_IP,
        "rbacGroupName": group,
        "onboardingStatus": "Onboarded",
        "machineTags": list(tags),
        "loggedOnUsers": logged_on,
    }


class DefenderEndpointMock(MockConnector):
    connector_id = "defender-endpoint"
    product = "Microsoft Defender for Endpoint"
    capabilities = (Capability.DETECTION,)
    isolated: dict[str, str]
    """Device entity id -> isolation type."""
    exposure: dict[str, str]
    """Device entity id -> exposure level set by ``add_machine`` (default Medium)."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.machines: dict[str, Payload] = {
            demo.LAPTOP: _machine(
                demo.LAPTOP_MDE_ID,
                demo.LAPTOP_NAME,
                demo.LAPTOP_IP,
                "Windows11",
                "ZH-Clients",
                "jmeier",
            ),
            demo.LAPTOP_2: _machine(
                demo.LAPTOP_2_MDE_ID,
                demo.LAPTOP_2_NAME,
                demo.LAPTOP_2_IP,
                "Windows11",
                "ZH-Clients",
                "msteiner",
            ),
            demo.FILE_SERVER: _machine(
                demo.FILE_SERVER_MDE_ID,
                demo.FILE_SERVER_NAME,
                demo.FILE_SERVER_IP,
                "WindowsServer2022",
                "ZH-Servers",
                None,
            ),
        }
        self.isolated = {}
        self.risk: dict[str, str] = dict.fromkeys(self.machines, "None")
        self.alerts: list[Payload] = []
        self.timeline: dict[str, list[Payload]] = {device: [] for device in self.machines}
        self.machine_actions: list[Payload] = []
        self.indicators: dict[str, Payload] = {}
        self.exposure = {}

        self._add_action(
            self._kind_spec(endpoint.ISOLATE),
            IsolateParams,
            self._isolate,
        )
        self._add_action(
            self._kind_spec(endpoint.RELEASE_ISOLATION),
            ReleaseParams,
            self._release,
        )
        self._add_action(
            self._kind_spec(endpoint.LIVE_RESPONSE),
            LiveResponseParams,
            self._live_response,
        )
        self._add_action(
            self._kind_spec(endpoint.BLOCK_IOC),
            BlockIocParams,
            self._block_ioc,
        )
        self._add_query("device", DeviceQuery, self._q_device)
        self._add_query("device_timeline", TimelineQuery, self._q_timeline)
        self._add_query("alerts", OptionalDeviceQuery, self._q_alerts)
        self._add_query("machine_actions", OptionalDeviceQuery, self._q_actions)
        self._add_query("indicators", NoQuery, self._q_indicators)

    def _render(self, device: str) -> Payload:
        machine = dict(self.machines[device])
        machine["isolationState"] = "Isolated" if device in self.isolated else "NotIsolated"
        machine["healthStatus"] = "Active"
        machine["riskScore"] = self.risk[device]
        machine["exposureLevel"] = self.exposure.get(
            device, "High" if device == demo.LAPTOP else "Medium"
        )
        return machine

    def _require(self, device: str) -> None:
        if device not in self.machines:
            raise self._not_found(f"machine {device}")

    def _inventory(self) -> list[InventoryItem]:
        items: list[InventoryItem] = []
        for device, machine in self.machines.items():
            rendered = self._render(device)
            name = str(machine["computerDnsName"]).split(".")[0].upper()
            rendered["aliases"] = [str(machine["id"]), str(machine["computerDnsName"])]
            items.append(inventory_item(device, name, rendered))
        return items

    def _state(self) -> Payload:
        return {
            "isolated": dict(self.isolated),
            "risk": dict(self.risk),
            "machineActions": list(self.machine_actions),
            "indicators": dict(self.indicators),
        }

    def _machine_action(
        self, device: str, action_type: str, requestor: str, comment: str, extra: Payload
    ) -> Payload:
        at = self._now()
        action: Payload = {
            "id": f"ma-{len(self.machine_actions) + 1:04d}-{demo.TENANT_ID[:8]}",
            "type": action_type,
            "status": "Succeeded",
            "machineId": self.machines[device]["id"],
            "computerDnsName": self.machines[device]["computerDnsName"],
            "requestor": requestor,
            "requestorComment": comment,
            "creationDateTimeUtc": iso(at),
            "lastUpdateDateTimeUtc": iso(at),
            **extra,
        }
        self.machine_actions.append(action)
        self.emit(self._next_event_id("mde-ma"), "machine_action", at, [device], action)
        return action

    def _isolate(self, params: IsolateParams, dry_run: bool) -> ActionOutcome:
        for device in params.device_ids:
            self._require(device)
        todo = [d for d in params.device_ids if d not in self.isolated]
        if dry_run:
            return ActionOutcome(
                f"would isolate {len(todo)} device(s) ({params.isolation_type}); "
                f"{len(params.device_ids) - len(todo)} already isolated",
                {"wouldIsolate": list(todo)},
            )
        actions: list[JsonValue] = []
        for device in todo:
            self.isolated[device] = params.isolation_type
            actions.append(
                self._machine_action(
                    device,
                    "Isolate",
                    "vibesoar",
                    params.comment,
                    {"isolationType": params.isolation_type},
                )
            )
        return ActionOutcome(f"isolated {len(todo)} device(s)", {"machineActions": actions})

    def _release(self, params: ReleaseParams, dry_run: bool) -> ActionOutcome:
        for device in params.device_ids:
            self._require(device)
        todo = [d for d in params.device_ids if d in self.isolated]
        if dry_run:
            return ActionOutcome(
                f"would release {len(todo)} device(s)", {"wouldRelease": list(todo)}
            )
        actions: list[JsonValue] = []
        for device in todo:
            del self.isolated[device]
            actions.append(
                self._machine_action(device, "Unisolate", "vibesoar", params.comment, {})
            )
        return ActionOutcome(f"released {len(todo)} device(s)", {"machineActions": actions})

    def _live_response(self, params: LiveResponseParams, dry_run: bool) -> ActionOutcome:
        self._require(params.device_id)
        commands: list[JsonValue] = [
            {"type": command.type, "params": [{"key": "Path", "value": command.argument}]}
            for command in params.commands
        ]
        if dry_run:
            return ActionOutcome(
                f"would run {len(commands)} live response command(s)", {"commands": commands}
            )
        results: list[JsonValue] = [
            {
                "index": index,
                "commandStatus": "Completed",
                "command": command,
                "outputRef": f"lr-{len(self.machine_actions) + 1:04d}-{index}",
            }
            for index, command in enumerate(commands)
        ]
        action = self._machine_action(
            params.device_id, "LiveResponse", "vibesoar", params.comment, {"commands": results}
        )
        return ActionOutcome(f"live response completed: {len(results)} command(s)", action)

    def _block_ioc(self, params: BlockIocParams, dry_run: bool) -> ActionOutcome:
        existing = self.indicators.get(params.value)
        if dry_run:
            verb = "would update" if existing else "would create"
            return ActionOutcome(f"{verb} block indicator {params.value}")
        at = self._now()
        indicator: Payload = {
            "id": existing["id"] if existing else str(6000 + len(self.indicators) + 1),
            "indicatorValue": params.value,
            "indicatorType": params.indicator_type,
            "action": "Block" if params.indicator_type == "FileSha256" else "BlockAndRemediate",
            "title": params.title,
            "severity": "High",
            "createdBy": "vibesoar",
            "creationTimeDateTimeUtc": iso(at),
            "expirationTime": iso(at + timedelta(days=params.expiration_days)),
        }
        self.indicators[params.value] = indicator
        self.emit(self._next_event_id("mde-ioc"), "indicator", at, [params.entity_id()], indicator)
        return ActionOutcome(f"indicator {params.value} blocked", indicator)

    def _q_device(self, params: DeviceQuery) -> list[Payload]:
        self._require(params.device_id)
        return [self._render(params.device_id)]

    def _q_timeline(self, params: TimelineQuery) -> list[Payload]:
        self._require(params.device_id)
        return self.timeline[params.device_id][-params.limit :]

    def _q_alerts(self, params: OptionalDeviceQuery) -> list[Payload]:
        if params.device_id is None:
            return list(self.alerts)
        self._require(params.device_id)
        machine_id = self.machines[params.device_id]["id"]
        return [alert for alert in self.alerts if alert["machineId"] == machine_id]

    def _q_actions(self, params: OptionalDeviceQuery) -> list[Payload]:
        if params.device_id is None:
            return list(self.machine_actions)
        self._require(params.device_id)
        machine_id = self.machines[params.device_id]["id"]
        return [a for a in self.machine_actions if a["machineId"] == machine_id]

    def _q_indicators(self, _params: NoQuery) -> list[Payload]:
        return list(self.indicators.values())

    def record_device_event(
        self, event_id: str, device: str, at: datetime, entity_ids: list[str], payload: Payload
    ) -> None:
        self._require(device)
        entry: Payload = {"timestamp": iso(at), "deviceId": self.machines[device]["id"], **payload}
        self.timeline[device].append(entry)
        self.emit(event_id, "device_event", at, [device, *entity_ids], entry)

    def add_machine(
        self,
        device: str,
        *,
        machine_id: str,
        name: str,
        ip: str,
        os_platform: str,
        group: str,
        user: str | None = None,
        domain: str = demo.AD_DOMAIN,
        tags: tuple[str, ...] = ("ZH",),
        exposure: str = "Medium",
    ) -> bool:
        """Onboard a machine (a story's host). Returns ``False`` if the device is already
        onboarded (the baseline's or another story's machine is kept as it is)."""
        if device in self.machines:
            return False
        self.machines[device] = _machine(
            machine_id, name, ip, os_platform, group, user, domain=domain, tags=tags
        )
        self.risk[device] = "None"
        self.timeline[device] = []
        self.exposure[device] = exposure
        return True

    def raise_alert(
        self,
        event_id: str,
        device: str,
        at: datetime,
        entity_ids: list[str],
        alert: Payload,
        *,
        publish: bool = True,
    ) -> None:
        """Record an alert on ``device``. ``publish=False``: the alert is in the machine's
        alert list (what enrichment reads) but not in ``fetch_events``, for alerts that
        KNOTS ingests through another source (Defender XDR) instead."""
        self._require(device)
        self.risk[device] = "High"
        full: Payload = {
            **alert,
            "machineId": self.machines[device]["id"],
            "computerDnsName": self.machines[device]["computerDnsName"],
            "alertCreationTime": iso(at),
        }
        self.alerts.append(full)
        if publish:
            self.emit(event_id, "alert", at, [device, *entity_ids], full)

    def auto_isolate(
        self, device: str, at: datetime, comment: str, *, event_id: str = "mde-ma-auto-isolate"
    ) -> None:
        """Defender's own automated response, not a KNOTS action."""
        self._require(device)
        self.isolated[device] = "Full"
        action: Payload = {
            "id": f"ma-auto-{len(self.machine_actions) + 1:04d}",
            "type": "Isolate",
            "status": "Succeeded",
            "isolationType": "Full",
            "machineId": self.machines[device]["id"],
            "computerDnsName": self.machines[device]["computerDnsName"],
            "requestor": "Automated investigation",
            "requestorComment": comment,
            "creationDateTimeUtc": iso(at),
            "lastUpdateDateTimeUtc": iso(at),
        }
        self.machine_actions.append(action)
        self.emit(event_id, "machine_action", at, [device], action)
