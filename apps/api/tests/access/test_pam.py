"""Connector output is untrusted: target planning and the PAM gateway's filters."""

import pytest

from vibesoar_api.access.pam import (
    EdrDevice,
    PamGateway,
    PamRefusedError,
    VaultAccount,
    credential_keys,
)
from vibesoar_api.access.runtime import LazyRegistry
from vibesoar_api.access.targets import JitRole, TargetError, plan_access
from vibesoar_connectors_mock.base import ActionOutcome
from vibesoar_connectors_mock.cyberark import CheckoutParams, CyberArkMock, StartSessionParams
from vibesoar_contracts.enums import AccessMethod

from .conftest import FILE_SERVER, LAPTOP


class StubGateway(PamGateway):
    def __init__(self, device: EdrDevice | None, accounts: list[VaultAccount]) -> None:
        super().__init__(LazyRegistry([]))
        self.device = device
        self.accounts = accounts

    async def edr_device(self, device_id: str) -> EdrDevice | None:
        return self.device

    async def vault_accounts(self, device_id: str) -> list[VaultAccount]:
        return self.accounts


def _account(account_id: str, user: str, platform: str, component: str = "PSM-RDP") -> VaultAccount:
    return VaultAccount(account_id, user, platform, (component,), None)


def test_credential_keys_are_found_at_any_depth() -> None:
    assert credential_keys({"a": [{"Password": "x"}], "credentialDelivery": "psm-only"}) == [
        "a[0].Password"
    ]
    assert credential_keys({"accessToken": "x", "nested": {"client_secret": 1}}) == [
        "accessToken",
        "nested.client_secret",
    ]
    assert credential_keys({"recordingRef": "r", "ticketId": "t", "footprint": 1}) == []


async def test_isolated_server_is_never_the_auto_approvable_edr_role() -> None:
    gateway = StubGateway(EdrDevice("m1", "WindowsServer2022", isolated=True), [])
    plan = await plan_access(gateway, FILE_SERVER, None, "avogel")
    assert (plan.role, plan.method) == (
        JitRole.SERVER_LIVE_RESPONSE,
        AccessMethod.EDR_LIVE_RESPONSE,
    )
    with pytest.raises(TargetError):
        await plan_access(gateway, FILE_SERVER, "edr_live_response", "avogel")


async def test_unknown_platform_counts_as_server() -> None:
    gateway = StubGateway(EdrDevice("m1", "Linux", isolated=True), [])
    assert (await plan_access(gateway, LAPTOP, None, "avogel")).role is JitRole.SERVER_LIVE_RESPONSE


async def test_workstation_admin_needs_the_edr_to_know_a_workstation() -> None:
    accounts = [_account("27_3", "vs-ladm", "WinDesktopLocal")]
    unknown = await plan_access(StubGateway(None, accounts), LAPTOP, None, "avogel")
    assert unknown.role is JitRole.SERVER_ADMIN
    known = StubGateway(EdrDevice("m1", "Windows11", isolated=False), accounts)
    assert (await plan_access(known, LAPTOP, None, "avogel")).role is JitRole.WORKSTATION_ADMIN


async def test_personal_accounts_of_others_are_never_used() -> None:
    accounts = [_account("31_7", "adm-avogel", "WinDomain")]
    with pytest.raises(TargetError, match="no_access_path"):
        await plan_access(StubGateway(None, accounts), FILE_SERVER, None, "bfrei")
    mine = [
        *accounts,
        _account("31_8", "adm-bfrei", "WinDomain"),
        _account("31_1", "svc", "WinDomain"),
    ]
    plan = await plan_access(StubGateway(None, mine), FILE_SERVER, None, "bfrei")
    assert (plan.account, plan.vault_account_id) == ("adm-bfrei", "31_8")


async def test_ssh_accounts_map_to_network_admin() -> None:
    gateway = StubGateway(None, [_account("31_9", "fgt-admin", "UnixSSH", "PSM-SSH")])
    plan = await plan_access(gateway, "device:fw-zh-01", None, "rhuber")
    assert (plan.role, plan.method) == (JitRole.NETWORK_ADMIN, AccessMethod.SSH_VIA_PAM)


async def test_unknown_platforms_and_components_are_skipped() -> None:
    gateway = StubGateway(
        None, [_account("1_1", "x", "Mainframe"), _account("1_2", "y", "WinDomain", "PSM-VNC")]
    )
    with pytest.raises(TargetError, match="no_access_path"):
        await plan_access(gateway, FILE_SERVER, None, "avogel")


class DirectVault(CyberArkMock):
    """Hands the password out instead of keeping it in the vault."""

    def _checkout(self, params: CheckoutParams, dry_run: bool) -> ActionOutcome:
        outcome = super()._checkout(params, dry_run)
        return ActionOutcome(outcome.message, {**outcome.data, "credentialDelivery": "direct"})


class UnrecordedVault(CyberArkMock):
    def _start_session(self, params: StartSessionParams, dry_run: bool) -> ActionOutcome:
        outcome = super()._start_session(params, dry_run)
        data = {k: v for k, v in outcome.data.items() if k != "recordingRef"}
        return ActionOutcome(outcome.message, data)


async def test_a_checkout_that_delivers_the_credential_is_refused_and_checked_in() -> None:
    vault = DirectVault()
    gateway = PamGateway(LazyRegistry([lambda: vault]))
    with pytest.raises(PamRefusedError) as raised:
        await gateway.checkout(
            account_id="31_7",
            user_id="avogel",
            ticket_id="SEC-INC-48213",
            reason="KNOTS SEC-INC-48213",
            minutes=60,
            key="k1",
        )
    assert raised.value.error_type == "credential_exposed"
    assert vault.checked_out == {}


async def test_no_recording_no_session() -> None:
    vault = UnrecordedVault()
    gateway = PamGateway(LazyRegistry([lambda: vault]))
    with pytest.raises(PamRefusedError, match="no_recording"):
        await gateway.start_recorded_session(
            account_id="31_7",
            device_id=FILE_SERVER,
            component="PSM-RDP",
            user_id="avogel",
            ticket_id="SEC-INC-48213",
            reason="KNOTS SEC-INC-48213",
            key="k2",
        )


async def test_vault_refusals_carry_no_connector_message() -> None:
    gateway = PamGateway(LazyRegistry([CyberArkMock]))
    with pytest.raises(PamRefusedError) as raised:
        await gateway.checkout(
            account_id="31_7",
            user_id="bfrei",
            ticket_id="SEC-INC-48213",
            reason="KNOTS SEC-INC-48213",
            minutes=60,
            key="k3",
        )
    assert str(raised.value) == "account_checkout: PermanentConnectorError"
    assert "bfrei" not in str(raised.value)
