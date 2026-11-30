"""NB-036: the Silver contract never refuses what the legacy path accepts.

For each record whose limits NB-031 and NB-032 aligned, the widest values today's parsers
accept (their own limits, or the contract's documented bounds where today's parser has
none) make a valid Silver record. A contract that tightens one of these limits fails here.
``silver.endpoint_alerts`` (the detection poll's ``Alert``) is proven through the notebook
in ``silver_detection/test_defender_endpoint.py``.
"""

from datetime import UTC, datetime
from typing import Final

from vibesoar_api.firewall.fortigate import FortiGatePolicy
from vibesoar_connector_sdk.kinds.nac import Host
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_contracts.silver import (
    MAX_ALERT_TECHNIQUES,
    MAX_RULE_OBJECTS,
    AccountKind,
    AccountRecord,
    EndpointAlertRecord,
    FirewallRuleRecord,
    NacHostRecord,
    RuleAction,
    SignInRecord,
)
from vibesoar_worker.ueba.payloads import AdUser, EntraSignIn, EntraUser

AT: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
UPN_320: Final = "u" * 300 + "@privatbank.example"


def test_a_directory_account_as_wide_as_active_directory_sends_it() -> None:
    legacy = AdUser.model_validate(
        {
            "sAMAccountName": "jmeier",
            "displayName": "D" * 300,
            "userPrincipalName": "u" * 1000 + "@privatbank.example",
            "department": "d" * 200,
            "office": "o" * 200,
        }
    )
    AccountRecord(
        source_id="active-directory",
        user_id="user:jmeier",
        login=legacy.sam_account_name,
        account_kind=AccountKind.DIRECTORY,
        display_name=legacy.display_name,
        user_principal_name=legacy.user_principal_name,
        department=legacy.department,
        office=legacy.office,
    )


def test_a_cloud_guest_without_a_knots_login_is_an_account() -> None:
    legacy = EntraUser.model_validate({"userPrincipalName": UPN_320[:320]})
    AccountRecord(
        source_id="entra-id",
        user_id="user:guest-0001@partner.example",
        login=None,
        account_kind=AccountKind.CLOUD,
        display_name="Guest",
        user_principal_name=legacy.user_principal_name,
    )


def test_a_sign_in_as_wide_as_entra_id_sends_it() -> None:
    legacy = EntraSignIn.model_validate(
        {
            "createdDateTime": AT.isoformat(),
            "userPrincipalName": UPN_320[:320],
            "location": {"city": "C" * 200},
            "status": {"errorCode": 0},
        }
    )
    SignInRecord(
        source_id="entra-id",
        sign_in_id="sign-in id with spaces " + "x" * 233,
        user_id="user:jmeier",
        user_principal_name=legacy.user_principal_name,
        at=legacy.created_date_time,
        success=legacy.status.error_code == 0,
        city=legacy.location.city,
    )


def test_a_firewall_rule_as_wide_as_fortigate_sends_it() -> None:
    names = [{"name": f"obj-{n:04d}-" + "n" * 70} for n in range(MAX_RULE_OBJECTS)]
    legacy = FortiGatePolicy.model_validate(
        {
            "policyid": 999_999,
            "name": "R" * 200,
            "srcintf": [{"name": "office-clients"}],
            "dstintf": [{"name": "srv-finance"}],
            "srcaddr": names,
            "dstaddr": names,
            "service": names,
            "action": "accept",
            "status": "enable",
            "comments": "c" * 1023,
            "hit_count": 10**9,
            "provenance": {
                "request_ticket_id": "FW REQ 2019/07 (legacy) " + "x" * 40,
                "business_owner_id": "Finance Team " + "x" * 51,
                "technical_owner_group_id": "Network Ops " + "x" * 52,
                "reason": "r" * 2000,
            },
        }
    )
    provenance = legacy.provenance
    assert provenance is not None
    FirewallRuleRecord(
        source_id="fortigate",
        rule_id="firewall_rule:88",
        policy_id=legacy.policyid,
        name=legacy.name,
        source_zone_ids=["zone:office-clients"],
        destination_zone_ids=["zone:srv-finance"],
        source_addresses=[n.name for n in legacy.srcaddr],
        destination_addresses=[n.name for n in legacy.dstaddr],
        services=[n.name for n in legacy.service],
        action=RuleAction.ACCEPT,
        enabled=True,
        comments=legacy.comments,
        hit_count=legacy.hit_count,
        request_ticket_id=provenance.request_ticket_id,
        business_owner_id=provenance.business_owner_id,
        technical_owner_group_id=provenance.technical_owner_group_id,
        reason=provenance.reason,
    )


def test_a_nac_host_as_wide_as_the_host_kind_sends_it() -> None:
    legacy = Host.model_validate(
        {"vlan": 5000, "switch": "s" * 300, "port": "p" * 300, "posture": "q" * 300}
    )
    NacHostRecord(
        source_id="fortinac",
        device_id="device:laptop-zh-0412",
        zone_id="zone:office-clients",
        vlan=legacy.vlan,
        switch=legacy.switch,
        port=legacy.port,
        posture=legacy.posture,
    )


def test_an_endpoint_alert_keeps_every_technique_and_id_the_poll_keeps() -> None:
    EndpointAlertRecord(
        source_id="defender-endpoint",
        external_id="da-ümläut-" + "x" * 180,
        title="T" * 300,
        severity=SignalSeverity.CRITICAL,
        occurred_at=AT,
        techniques=[f"T{1000 + n}" for n in range(MAX_ALERT_TECHNIQUES)],
    )
