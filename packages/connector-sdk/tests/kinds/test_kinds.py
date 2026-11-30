"""The action and query kinds (CN-010): the allowlist, the floors and ceilings, tier 0, and
that the mocks build everything from them."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import ActionParams, ActionSpec
from vibesoar_connector_sdk.kinds import (
    ACTION_KINDS,
    QUERY_KINDS,
    TIER0_NAMESPACES,
    ActionKind,
    KindRefusal,
    KindViolationError,
    QueryKind,
    action_kind,
    cti,
    endpoint,
    lakehouse,
    mail,
    pam,
    pim,
    query_kind,
)
from vibesoar_connector_sdk.kinds.base import action_registry, query_registry
from vibesoar_connectors_mock.base import MockConnector, QueryRoute
from vibesoar_connectors_mock.cyberark import CheckoutParams as VaultCheckoutParams
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.suite import MockSuite, build_suite
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ActionKindContract, DryRunMode
from vibesoar_contracts.enums import Capability, ConnectorImplementation, RiskClass

CONTENT_ONLY = frozenset(kind.id for kind in (*lakehouse.QUERIES, *cti.QUERIES))
"""Query kinds no code mock answers: implemented by named statements of a definition
(``databricks-lakehouse``, LY-032) or by the TAXII definitions ``taxii-cti`` (AN-030) and
``taxii-cti-publish`` (``cti.object`` and ``cti.status``, AN-034)."""
CONTENT_ONLY_ACTIONS = frozenset(kind.id for kind in cti.ACTIONS)
"""Action kinds no code mock implements: ``cti.publish_objects`` (the ``taxii-cti``
definition against the mock world's TAXII server, AN-031 and AN-032)."""

NAMESPACES: dict[str, str] = {
    "defender-endpoint": "endpoint",
    "defender-office": "mail",
    "fortigate": "firewall",
    "fortinac": "nac",
    "active-directory": "directory",
    "entra-id": "entra",
    "entra-pim": "pim",
    "cyberark": "pam",
    "tenable": "vuln",
    "anyrun": "sandbox",
    "threat-intel": "intel",
    "citrix": "citrix",
    "servicenow-cmdb": "cmdb",
}
"""The query namespace of each mock product."""

NON_CODE = (ConnectorImplementation.DECLARATIVE, ConnectorImplementation.SCRIPT)


def _query_model(mock: MockConnector, name: str) -> type[object]:
    route = mock._queries[name]
    assert isinstance(route, QueryRoute)
    model: type[object] = route.model
    return model


def test_todays_30_actions_and_36_query_kinds() -> None:
    """AN-034 added the query kinds ``cti.status`` and ``cti.object``."""
    assert len(ACTION_KINDS) == 30
    assert len(QUERY_KINDS) == 36
    assert {
        "lakehouse.hunt",
        "ueba.peer_baseline",
        "cti.objects",
        "cti.object",
        "cti.status",
    } == CONTENT_ONLY
    assert {"cti.publish_objects"} == CONTENT_ONLY_ACTIONS
    assert list(ACTION_KINDS) == sorted(ACTION_KINDS)
    assert all(kind_id == kind.id for kind_id, kind in ACTION_KINDS.items())
    assert all(kind_id == kind.id for kind_id, kind in QUERY_KINDS.items())


def test_exactly_pam_and_pim_are_tier0() -> None:
    tier0_actions = {k for k, kind in ACTION_KINDS.items() if kind.tier0}
    tier0_queries = {k for k, kind in QUERY_KINDS.items() if kind.tier0}
    assert len(tier0_actions) == 6
    assert len(tier0_queries) == 4
    assert {k.split(".")[0] for k in tier0_actions | tier0_queries} == TIER0_NAMESPACES
    assert all(
        not kind.tier0 for kind in ACTION_KINDS.values() if kind.namespace not in {"pam", "pim"}
    )


def test_a_tier0_flag_must_match_the_namespace() -> None:
    with pytest.raises(ValidationError, match="tier 0"):
        ActionKind(
            id="pam.checkout_account",
            capability=Capability.IDENTITY,
            title="x",
            params_model=pam.CheckoutParams,
            risk_floor=RiskClass.HIGH,
        )
    with pytest.raises(ValidationError, match="tier 0"):
        QueryKind(
            namespace="endpoint", name="device", params_model=endpoint.DeviceQuery, tier0=True
        )


def test_every_kind_has_a_dry_run_and_one_write_per_target() -> None:
    """TAXII has no native dry run: the preview is the exact JSON (ADR 0030 CT6)."""
    for kind in ACTION_KINDS.values():
        if kind.id in CONTENT_ONLY_ACTIONS:
            assert kind.dry_run_modes == (DryRunMode.PREVIEW,)
        else:
            assert kind.dry_run_modes == (DryRunMode.NATIVE, DryRunMode.PREVIEW)
        assert kind.requires_dry_run
        assert kind.writes_per_target == 1
        assert 1 <= kind.timeout_ceiling_seconds <= 600


def test_unknown_kinds_are_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        action_kind("endpoint.wipe")
    assert error.value.reason is KindRefusal.UNKNOWN_KIND
    with pytest.raises(KindViolationError):
        query_kind("endpoint", "registry")
    assert query_kind("directory", "user") is not query_kind("entra", "user")


def test_registries_refuse_duplicates() -> None:
    with pytest.raises(ValueError, match="twice"):
        action_registry([endpoint.ISOLATE, endpoint.ISOLATE])
    with pytest.raises(ValueError, match="twice"):
        query_registry([endpoint.DEVICE, endpoint.DEVICE])


def test_the_contract_as_data() -> None:
    for kind in ACTION_KINDS.values():
        contract = kind.contract()
        assert isinstance(contract, ActionKindContract)
        assert contract.risk_floor is kind.risk_floor
        assert contract.tier0 is kind.tier0
        assert contract.params_schema == kind.spec("kinds").definition().params_schema
    isolate = endpoint.ISOLATE.contract().model_dump(mode="json")
    assert isolate["blastRadiusCeiling"] == 5
    assert isolate["dryRunModes"] == ["native", "preview"]


async def test_every_mock_spec_is_its_kinds_spec() -> None:
    seen: set[str] = set()
    for mock in build_suite().all():
        for spec in (await mock.describe()).actions:
            kind = action_kind(spec.id)
            seen.add(kind.id)
            assert kind.namespace == spec.id.split(".")[0]
            if spec.id == "pam.checkout_account":
                assert spec.params_model is VaultCheckoutParams
                assert issubclass(spec.params_model, pam.CheckoutParams)
                assert spec == kind.spec(mock.connector_id, params_model=VaultCheckoutParams)
            else:
                assert spec.params_model is kind.params_model
                assert spec == kind.spec(mock.connector_id)
    assert seen == set(ACTION_KINDS) - CONTENT_ONLY_ACTIONS


async def test_every_mock_query_uses_its_kinds_params_model() -> None:
    seen: set[str] = set()
    for mock in build_suite().all():
        namespace = NAMESPACES[mock.connector_id]
        for name in (await mock.describe()).query_kinds:
            kind = query_kind(namespace, name)
            seen.add(kind.id)
            assert _query_model(mock, name) is kind.params_model
    assert seen == set(QUERY_KINDS) - CONTENT_ONLY


def test_todays_spec_is_the_floor_and_the_ceilings() -> None:
    spec = endpoint.LIVE_RESPONSE.spec("defender-endpoint")
    assert isinstance(spec, ActionSpec)
    assert spec.risk_class is RiskClass.HIGH
    assert spec.blast_radius_limit == 1
    assert spec.timeout_seconds == 120.0
    assert spec.supports_dry_run


def test_a_stricter_spec_is_allowed() -> None:
    spec = endpoint.ISOLATE.spec(
        "edr", risk_class=RiskClass.CRITICAL, blast_radius_limit=2, timeout_seconds=10
    )
    assert spec.risk_class is RiskClass.CRITICAL
    assert spec.blast_radius_limit == 2
    assert spec.timeout_seconds == 10
    assert mail.BLOCK_SENDER.spec("mail", blast_radius_limit=3).blast_radius_limit == 3


def test_a_risk_below_the_floor_is_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        endpoint.ISOLATE.spec("edr", risk_class=RiskClass.MEDIUM)
    assert error.value.reason is KindRefusal.RISK_BELOW_FLOOR
    assert error.value.kind_id == "endpoint.isolate"


def test_a_blast_radius_above_the_ceiling_is_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        endpoint.ISOLATE.spec("edr", blast_radius_limit=6)
    assert error.value.reason is KindRefusal.BLAST_RADIUS_ABOVE_CEILING


def test_a_timeout_above_the_ceiling_is_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        endpoint.ISOLATE.spec("edr", timeout_seconds=30.5)
    assert error.value.reason is KindRefusal.TIMEOUT_ABOVE_CEILING


@pytest.mark.parametrize("implementation", NON_CODE)
@pytest.mark.parametrize("kind", [k for k in ACTION_KINDS.values() if k.tier0], ids=str)
def test_a_tier0_kind_refuses_a_non_code_implementation(
    kind: ActionKind, implementation: ConnectorImplementation
) -> None:
    with pytest.raises(KindViolationError) as error:
        kind.spec("vault", implementation=implementation)
    assert error.value.reason is KindRefusal.TIER0_NOT_CODE
    with pytest.raises(KindViolationError):
        kind.check_implementation(implementation)
    kind.check_implementation(None)


@pytest.mark.parametrize("implementation", NON_CODE)
def test_tier0_query_kinds_refuse_a_non_code_implementation(
    implementation: ConnectorImplementation,
) -> None:
    for kind in (pim.ELIGIBLE_ROLES, pim.ACTIVE_ASSIGNMENTS, pam.ACCOUNTS, pam.SESSIONS):
        with pytest.raises(KindViolationError):
            kind.check_implementation(implementation)
    endpoint.DEVICE.check_implementation(ConnectorImplementation.DECLARATIVE)


def test_other_kinds_accept_content_implementations() -> None:
    for implementation in NON_CODE:
        spec = endpoint.ISOLATE.spec("edr", implementation=implementation)
        assert spec == endpoint.ISOLATE.spec("edr")


class _Wider(pam.CheckoutParams):
    extra_field: str | None = None


class _Unrelated(ActionParams):
    account_id: str


def test_only_a_code_connector_refines_the_params_model_with_the_same_schema() -> None:
    kind = pam.CHECKOUT_ACCOUNT
    assert kind.spec("cyberark", params_model=VaultCheckoutParams).params_model is (
        VaultCheckoutParams
    )
    for model in (_Wider, _Unrelated):
        with pytest.raises(KindViolationError) as error:
            kind.spec("cyberark", params_model=model)
        assert error.value.reason is KindRefusal.PARAMS_MODEL_MISMATCH
    with pytest.raises(KindViolationError):
        endpoint.ISOLATE.spec(
            "edr",
            params_model=_Unrelated,
            implementation=ConnectorImplementation.DECLARATIVE,
        )


def test_params_validators_moved_verbatim() -> None:
    with pytest.raises(ValidationError, match="not a valid DomainName"):
        endpoint.BlockIocParams.model_validate(
            {"indicatorType": "DomainName", "value": "not a domain", "title": "x"}
        )
    ioc = endpoint.BlockIocParams.model_validate(
        {"indicatorType": "IpAddress", "value": "203.0.113.47", "title": "C2"}
    )
    assert ioc.targets() == ["ip:203.0.113.47"]
    checkout = VaultCheckoutParams.model_validate(
        {"accountId": "27_3", "requestedBy": "avogel", "ticketId": "SEC-INC-48213", "reason": "x"}
    )
    assert checkout.targets() == ["device:laptop-zh-0412"]
    assert pam.CheckoutParams.model_validate(checkout.model_dump()).targets() == []


DEMO_QUERIES: list[tuple[str, str, dict[str, JsonValue]]] = [
    ("defender-endpoint", "device", {"deviceId": "device:laptop-zh-0412"}),
    ("defender-endpoint", "alerts", {}),
    ("defender-endpoint", "machine_actions", {}),
    ("defender-endpoint", "device_timeline", {"deviceId": "device:laptop-zh-0412"}),
    ("fortinac", "host", {"deviceId": "device:laptop-zh-0412"}),
    ("fortigate", "traffic_log", {}),
    ("fortigate", "policies_matching", {"srcIp": "192.0.2.45", "dstIp": "198.51.100.20"}),
    ("fortigate", "policy", {"ruleId": "firewall_rule:fw-zh-01-88"}),
    ("fortigate", "address_objects", {}),
    ("defender-office", "message", {"messageId": "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13"}),
    ("defender-office", "messages_by_sender", {"sender": "billing@invoices-portal.example"}),
    (
        "anyrun",
        "analysis",
        {"sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"},
    ),
    ("entra-id", "user", {"userId": "jmeier"}),
    ("entra-id", "risky_user", {"userId": "jmeier"}),
    ("entra-id", "sign_ins", {"userId": "jmeier"}),
    ("tenable", "asset_vulnerabilities", {"deviceId": "device:laptop-zh-0412"}),
    ("active-directory", "user", {"userId": "jmeier"}),
    ("active-directory", "user_groups", {"userId": "jmeier"}),
    ("entra-pim", "eligible_roles", {"userId": "avogel"}),
    ("entra-pim", "active_assignments", {}),
    ("cyberark", "accounts", {}),
    ("cyberark", "sessions", {"activeOnly": False}),
    ("servicenow-cmdb", "services", {}),
    ("servicenow-cmdb", "service_instances", {}),
    ("servicenow-cmdb", "hosts", {}),
]


async def _run(mock: MockConnector, action_id: str, raw: dict[str, JsonValue]) -> None:
    spec = next(s for s in (await mock.describe()).actions if s.id == action_id)
    params = spec.parse_params(raw)
    await mock.execute(action_id, params, dry_run=False, idempotency_key=f"k-{action_id}")


async def _start_jit_access(suite: MockSuite) -> None:
    """A live JIT session and an active role, so those answers are not empty."""
    await _run(
        suite.cyberark,
        "pam.start_recorded_session",
        {
            "accountId": "27_3",
            "targetDeviceId": "device:laptop-zh-0412",
            "connectionComponent": "PSM-RDP",
            "requestedBy": "avogel",
            "ticketId": "SEC-INC-48213",
            "reason": "contain",
        },
    )
    await _run(
        suite.entra_pim,
        "pim.activate_role",
        {
            "userId": "avogel",
            "role": "security-operator",
            "ticketId": "SEC-INC-48213",
            "justification": "contain the laptop",
        },
    )


def test_the_consumed_query_kinds_have_a_result_model() -> None:
    consumed = {f"{NAMESPACES[c]}.{name}" for c, name, _ in DEMO_QUERIES}
    with_model = {k for k, kind in QUERY_KINDS.items() if kind.result_model is not None}
    assert with_model == consumed | CONTENT_ONLY


async def test_every_demo_answer_meets_its_result_model() -> None:
    suite = build_demo_suite(now=lambda: datetime(2026, 10, 28, 9, 0, tzinfo=UTC))
    await _start_jit_access(suite)
    for connector_id, name, params in DEMO_QUERIES:
        kind = query_kind(NAMESPACES[connector_id], name)
        model = kind.result_model
        assert model is not None
        answer = await suite.get(connector_id).query(name, params)
        assert answer.items, kind.id
        assert len(answer.items) <= kind.max_items
        for item in answer.items:
            parsed = model.model_validate(item)
            assert parsed.model_dump(by_alias=True, exclude_unset=True).keys() <= item.keys()


def test_result_items_keep_unknown_fields_and_refuse_wrong_types() -> None:
    machine = endpoint.Machine.model_validate({"id": "m-1", "vendorField": 1})
    assert machine.model_extra == {"vendorField": 1}
    with pytest.raises(ValidationError):
        endpoint.Machine.model_validate({"id": "m-1", "isolationState": ["Isolated"]})
