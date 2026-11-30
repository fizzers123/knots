import json
from datetime import UTC, datetime

import pytest

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorRegistry,
    InvalidParamsError,
    PermanentConnectorError,
    RiskClassApprovalRule,
    plan_run,
)
from vibesoar_connectors_mock import MockSuite, demo
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_contracts.actions import ActionRunCreate
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActionRunStatus


async def run(
    registry: ConnectorRegistry,
    action_id: str,
    raw: dict[str, JsonValue],
    *,
    dry_run: bool = False,
    key: str = "key-1",
) -> dict[str, JsonValue]:
    spec, runner = registry.runner_for_action(action_id)
    result = await runner.execute(
        spec, spec.parse_params(raw), dry_run=dry_run, idempotency_key=key
    )
    assert result.dry_run is dry_run
    return result.data


async def test_every_action_dry_runs_without_change_then_acts(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    for index, (action_id, raw) in enumerate(EXAMPLE_ACTION_PARAMS.items()):
        spec, runner = registry.runner_for_action(action_id)
        mock = replayed.get(spec.connector_id)
        before = mock.snapshot()
        params = spec.parse_params(raw)
        preview = await runner.execute(spec, params, dry_run=True, idempotency_key=f"dry-{index}")
        assert preview.dry_run is True
        assert preview.message
        assert mock.snapshot() == before, f"dry run of {action_id} changed state"
        result = await runner.execute(spec, params, dry_run=False, idempotency_key=f"run-{index}")
        assert result.dry_run is False
        assert result.targets == params.targets() or action_id == "pam.checkin_account"
        assert result.data["clientRequestId"] == f"run-{index}"
        assert mock.snapshot() != before, f"{action_id} changed nothing"


async def test_same_idempotency_key_acts_once(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    raw = EXAMPLE_ACTION_PARAMS["endpoint.isolate"]
    first = await run(registry, "endpoint.isolate", raw, key="iso-1")
    after_first = replayed.defender_endpoint.snapshot()
    second = await run(registry, "endpoint.isolate", raw, key="iso-1")
    assert second == first
    assert replayed.defender_endpoint.snapshot() == after_first


async def test_reused_key_for_other_params_is_a_conflict(registry: ConnectorRegistry) -> None:
    await run(registry, "endpoint.isolate", EXAMPLE_ACTION_PARAMS["endpoint.isolate"], key="k")
    other: dict[str, JsonValue] = {"deviceIds": ["device:fs-zh01"], "comment": "other"}
    with pytest.raises(PermanentConnectorError, match="409"):
        await run(registry, "endpoint.isolate", other, key="k")


async def test_empty_idempotency_key_is_refused(registry: ConnectorRegistry) -> None:
    with pytest.raises(PermanentConnectorError, match="idempotency"):
        await run(registry, "vuln.start_scan", EXAMPLE_ACTION_PARAMS["vuln.start_scan"], key=" ")


async def test_unknown_action_and_wrong_params_are_refused(replayed: MockSuite) -> None:
    mock = replayed.defender_endpoint
    with pytest.raises(PermanentConnectorError, match="404"):
        await mock.execute("endpoint.wipe", ActionParams(), dry_run=False, idempotency_key="k")
    with pytest.raises(PermanentConnectorError, match="400"):
        await mock.execute("endpoint.isolate", ActionParams(), dry_run=False, idempotency_key="k")


async def test_isolate_shows_in_device_and_events(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    await run(registry, "endpoint.isolate", EXAMPLE_ACTION_PARAMS["endpoint.isolate"])
    _, runner = registry.runner_for_action("endpoint.isolate")
    device = await runner.query("device", {"deviceId": "device:laptop-zh-0388"})
    assert device.items[0]["isolationState"] == "Isolated"
    kinds = [e.kind for e in await replayed.defender_endpoint.fetch_events(_epoch())]
    defenders_own_isolation_plus_ours = 2
    assert kinds.count("machine_action") == defenders_own_isolation_plus_ours


async def test_isolate_unknown_device_is_permanent(registry: ConnectorRegistry) -> None:
    raw: dict[str, JsonValue] = {"deviceIds": ["device:laptop-zh-9999"], "comment": "x"}
    with pytest.raises(PermanentConnectorError, match="404"):
        await run(registry, "endpoint.isolate", raw)


@pytest.mark.parametrize(
    ("count", "status"),
    [(5, ActionRunStatus.QUEUED), (6, ActionRunStatus.WAITING_FOR_APPROVAL)],
)
def test_blast_radius_above_five_devices_needs_approval(
    registry: ConnectorRegistry, count: int, status: ActionRunStatus
) -> None:
    """release_isolation is medium risk: only the blast radius can require approval."""
    devices: list[JsonValue] = [f"device:laptop-zh-{n:04d}" for n in range(count)]
    plan = plan_run(
        registry.catalog,
        RiskClassApprovalRule(),
        ActionRunCreate(
            action_id="endpoint.release_isolation",
            params={"deviceIds": devices, "comment": "mass release"},
            dry_run=False,
            idempotency_key=f"mass-release-{count}",
        ),
    )
    assert plan.initial_status is status


async def test_purge_moves_both_campaign_mails(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    data = await run(registry, "mail.purge", EXAMPLE_ACTION_PARAMS["mail.purge"])
    assert data["messageCount"] == 2
    assert set(replayed.defender_office.locations.values()) == {"DeletedItems"}


async def test_purge_unknown_message_is_permanent(registry: ConnectorRegistry) -> None:
    raw: dict[str, JsonValue] = {"messageIds": ["mail:does-not-exist"]}
    with pytest.raises(PermanentConnectorError, match="404"):
        await run(registry, "mail.purge", raw)


async def test_reset_password_never_returns_a_password(registry: ConnectorRegistry) -> None:
    spec, runner = registry.runner_for_action("directory.reset_password")
    result = await runner.execute(
        spec,
        spec.parse_params(EXAMPLE_ACTION_PARAMS["directory.reset_password"]),
        dry_run=False,
        idempotency_key="pw-1",
    )
    text = result.model_dump_json().lower()
    assert 'password":' not in text.replace("mustchangepasswordatnextlogon", "")
    assert "temporarypassword" not in text


async def test_group_membership_carries_its_request(registry: ConnectorRegistry) -> None:
    await run(
        registry, "directory.add_group_member", EXAMPLE_ACTION_PARAMS["directory.add_group_member"]
    )
    _, runner = registry.runner_for_action("directory.add_group_member")
    groups = await runner.query("user_groups", {"userId": "jmeier"})
    granted = {item["groupId"]: item["grantedByRequestId"] for item in groups.items}
    assert granted["gg-zh-client-advisory"] == "ACC-REQ-31877"
    assert granted["gg-zh-finance"] == "ACC-REQ-29815"
    await run(
        registry,
        "directory.remove_group_member",
        {
            "userId": "jmeier",
            "groupId": "gg-zh-client-advisory",
            "requestTicketId": "ACC-REQ-31878",
        },
        key="rm-1",
    )
    groups = await runner.query("user_groups", {"userId": "jmeier"})
    assert "gg-zh-client-advisory" not in {item["groupId"] for item in groups.items}


async def test_unknown_user_or_group_is_permanent(registry: ConnectorRegistry) -> None:
    with pytest.raises(PermanentConnectorError, match="404"):
        await run(
            registry,
            "directory.add_group_member",
            {"userId": "nobody", "groupId": "gg-zh-finance", "requestTicketId": "ACC-REQ-1234"},
        )
    with pytest.raises(PermanentConnectorError, match="404"):
        await run(
            registry,
            "directory.add_group_member",
            {"userId": "jmeier", "groupId": "gg-unknown", "requestTicketId": "ACC-REQ-1234"},
        )


def test_group_change_without_ticket_is_invalid(registry: ConnectorRegistry) -> None:
    spec = registry.catalog.get("directory.add_group_member")
    with pytest.raises(InvalidParamsError):
        spec.parse_params({"userId": "jmeier", "groupId": "gg-zh-finance"})


async def test_revoke_sessions_sets_valid_from(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    await run(registry, "entra.revoke_sessions", EXAMPLE_ACTION_PARAMS["entra.revoke_sessions"])
    assert replayed.entra_id.sessions_valid_from["jmeier"] is not None


async def test_firewall_push_object_and_block_ip(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    await run(registry, "firewall.push_object", EXAMPLE_ACTION_PARAMS["firewall.push_object"])
    await run(registry, "firewall.block_ip", EXAMPLE_ACTION_PARAMS["firewall.block_ip"], key="b")
    members = replayed.fortigate.groups["VS-Blocklist"]
    assert members == ["VS-C2-update-check", "VS-Block-203.0.113.47"]


async def test_blocking_an_internal_address_is_refused(registry: ConnectorRegistry) -> None:
    raw: dict[str, JsonValue] = {"ipAddresses": ["192.0.2.45"], "comment": "oops"}
    with pytest.raises(PermanentConnectorError, match="403"):
        await run(registry, "firewall.block_ip", raw)


@pytest.mark.parametrize(
    ("action_id", "raw"),
    [
        (
            "firewall.push_object",
            {"name": "x1", "type": "fqdn", "value": "evil.com", "comment": "c"},
        ),
        (
            "firewall.push_object",
            {"name": "x1", "type": "ipmask", "value": "not-an-ip", "comment": "c"},
        ),
        ("endpoint.block_ioc", {"indicatorType": "IpAddress", "value": "300.1.1.1", "title": "t"}),
        ("endpoint.block_ioc", {"indicatorType": "FileSha256", "value": "abc", "title": "t"}),
        (
            "endpoint.live_response",
            {
                "deviceId": "device:laptop-zh-0412",
                "comment": "c",
                "commands": [{"type": "RunScript", "argument": "a; rm"}],
            },
        ),
        (
            "pim.activate_role",
            {
                "userId": "avogel",
                "role": "security-operator",
                "ticketId": "SEC-INC-48213",
                "justification": "short",
            },
        ),
        (
            "pam.checkout_account",
            {
                "accountId": "27_3",
                "requestedBy": "avogel",
                "ticketId": "not-a-ticket",
                "reason": "r",
            },
        ),
        ("endpoint.isolate", {"deviceIds": [], "comment": "c"}),
        (
            "endpoint.isolate",
            {"deviceIds": ["device:laptop-zh-0412"], "comment": "c", "unknownField": True},
        ),
    ],
)
def test_invalid_params_are_rejected(
    registry: ConnectorRegistry, action_id: str, raw: dict[str, JsonValue]
) -> None:
    with pytest.raises(InvalidParamsError) as caught:
        registry.catalog.get(action_id).parse_params(raw)
    assert json.dumps(raw) not in str(caught.value)


async def test_pim_activation_checks_eligibility_and_duration(
    registry: ConnectorRegistry,
) -> None:
    base: dict[str, JsonValue] = {
        "ticketId": "SEC-INC-48213",
        "justification": "Live response on LAPTOP-ZH-0412",
    }
    with pytest.raises(PermanentConnectorError, match="403"):
        await run(
            registry,
            "pim.activate_role",
            {**base, "userId": "jmeier", "role": "security-operator"},
        )
    with pytest.raises(PermanentConnectorError, match="at most 120"):
        await run(
            registry,
            "pim.activate_role",
            {**base, "userId": "avogel", "role": "security-administrator", "durationMinutes": 240},
        )
    data = await run(registry, "pim.activate_role", EXAMPLE_ACTION_PARAMS["pim.activate_role"])
    assert data["ticketInfo"] == {"ticketNumber": "SEC-INC-48213", "ticketSystem": "KNOTS"}


async def test_pam_checkout_is_exclusive_and_needs_safe_membership(
    registry: ConnectorRegistry,
) -> None:
    data = await run(
        registry, "pam.checkout_account", EXAMPLE_ACTION_PARAMS["pam.checkout_account"]
    )
    assert data["credentialDelivery"] == "psm-only"
    assert "password" not in {key.lower() for key in data}
    other: dict[str, JsonValue] = {
        **EXAMPLE_ACTION_PARAMS["pam.checkout_account"],
        "requestedBy": "rkeller",
    }
    with pytest.raises(PermanentConnectorError, match="409"):
        await run(registry, "pam.checkout_account", other, key="k2")
    outsider: dict[str, JsonValue] = {
        **EXAMPLE_ACTION_PARAMS["pam.checkout_account"],
        "requestedBy": "jmeier",
    }
    with pytest.raises(PermanentConnectorError, match="403"):
        await run(registry, "pam.checkout_account", outsider, key="k3")


async def test_recorded_session_has_recording_reference(registry: ConnectorRegistry) -> None:
    data = await run(
        registry, "pam.start_recorded_session", EXAMPLE_ACTION_PARAMS["pam.start_recorded_session"]
    )
    assert str(data["recordingRef"]).startswith("psm-rec-")
    assert data["isLive"] is True
    wrong_target: dict[str, JsonValue] = {
        **EXAMPLE_ACTION_PARAMS["pam.start_recorded_session"],
        "targetDeviceId": "device:laptop-zh-0412",
    }
    with pytest.raises(PermanentConnectorError, match="not for that target"):
        await run(registry, "pam.start_recorded_session", wrong_target, key="k2")


async def test_scan_can_be_queried(registry: ConnectorRegistry) -> None:
    data = await run(registry, "vuln.start_scan", EXAMPLE_ACTION_PARAMS["vuln.start_scan"])
    _, runner = registry.runner_for_action("vuln.start_scan")
    scan = await runner.query("scan", {"scanId": data["scanId"]})
    assert scan.items[0]["status"] == "running"
    with pytest.raises(PermanentConnectorError, match="404"):
        await runner.query("scan", {"scanId": 1})


async def test_logoff_ends_the_citrix_session(
    replayed: MockSuite, registry: ConnectorRegistry
) -> None:
    await run(registry, "citrix.logoff_session", EXAMPLE_ACTION_PARAMS["citrix.logoff_session"])
    assert replayed.citrix.state == {"jmeier": "LoggedOff", "msteiner": "Active"}
    with pytest.raises(PermanentConnectorError, match="404"):
        await run(
            registry, "citrix.logoff_session", {"userIds": ["nobody"], "reason": "r"}, key="k2"
        )


async def test_sandbox_returns_known_report(registry: ConnectorRegistry) -> None:
    data = await run(
        registry,
        "sandbox.submit_file",
        {"sha256": demo.ZIP_SHA256, "fileName": demo.ZIP_NAME},
    )
    assert data["verdict"] == "malicious"


def _epoch() -> datetime:
    return datetime(2000, 1, 1, tzinfo=UTC)
