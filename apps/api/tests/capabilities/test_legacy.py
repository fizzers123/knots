"""The legacy mapping (ND13 to ND15): every shipped flow and connector definition maps to
the notebook of section 1.3, every id fits the contract's patterns before it is returned,
and ``resolveLegacyNotebook`` answers the redirects of NB-070."""

import json
import re

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities import legacy
from vibesoar_api.connector_content import files
from vibesoar_connector_sdk.content import compile_definition, read_folder
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint, FlowStage
from vibesoar_contracts.ids import NOTEBOOK_STEM_PATTERN
from vibesoar_contracts.notebooks import LegacyMapping, NotebookKind

from .conftest import ROOT, SHIPPED, Caller, add_flow

NOTEBOOK_ID = re.compile(rf"^({'|'.join(c.value for c in Capability)})/{NOTEBOOK_STEM_PATTERN}$")
FLOWS: dict[str, str] = {
    "cmdb-service-context": "ticketing/enrich-service-context",
    "defender-office": "detection/silver-defender-office",
    "defender-xdr": "detection/silver-defender-xdr",
    "dlp-gateway": "detection/silver-dlp-gateway",
    "entra-id-protection": "detection/silver-entra-id-protection",
    "fortianalyzer": "detection/silver-fortianalyzer",
    "portal": "detection/silver-portal",
    "report-phishing": "detection/silver-report-phishing",
    "sentinel": "detection/silver-sentinel",
    "simple-detection": "detection/decide-detection-rules",
    "simple-firewall-recert": "firewall_policy/decide-firewall-recertification",
    "simple-firewall-risk": "firewall_policy/decide-firewall-change-risk",
    "simple-jml": "identity/decide-identity-jml",
    "simple-phishing-triage": "detection/decide-phishing-triage",
    "simple-sample-score": "ueba/decide-sample-score",
    "simple-sod": "identity/decide-identity-sod",
    "simple-ueba": "ueba/decide-ueba-user-risk",
    "simple-vuln-priority": "ticketing/decide-vulnerability-priority",
}
"""Section 1.3 and ND14 of the backlog."""


def _shipped_flows() -> dict[str, legacy.Target | None]:
    found: dict[str, legacy.Target | None] = {}
    for notebook in sorted((ROOT / "flows").glob("*/flow.ipynb")):
        meta = json.loads(notebook.read_text(encoding="utf-8"))["metadata"]["knots"]
        point = meta.get("decisionPoint")
        flow_id = notebook.parent.name
        found[flow_id] = legacy.flow_target(
            flow_id,
            stage=FlowStage(meta["stage"]),
            source_id=meta.get("sourceId"),
            decision_point=None if point is None else DecisionPoint(point),
        )
    return found


def _definitions() -> dict[str, CompiledDefinition]:
    found: dict[str, CompiledDefinition] = {}
    for folder in sorted(p for p in SHIPPED.iterdir() if (p / "connector.yaml").is_file()):
        connector_id = folder.name
        loaded = files.baseline_files(SHIPPED, connector_id)
        definition = read_folder(connector_id, loaded.files)
        compiled = compile_definition(
            definition.definition, scripts=definition.scripts, expected_id=connector_id
        )
        found[connector_id] = compiled.compiled
    return found


def test_every_shipped_flow_maps_to_its_notebook() -> None:
    found = {k: (v.notebook_id if v is not None else None) for k, v in _shipped_flows().items()}
    assert found == FLOWS


def test_every_shipped_definition_maps_as_section_1_3() -> None:
    """The definitions include Exabeam (FT-021), taxii-cti (AN-032) and taxii-cti-publish.
    The push collection's writer never becomes a notebook (AN-034): no target at all, so
    no Act notebook can implement its POST in place of the publish step cti-sightings."""
    definitions = _definitions()
    assert len(definitions) == 21
    publish = definitions.pop("taxii-cti-publish")
    assert legacy.intake_target("taxii-cti-publish", publish) is None
    assert legacy.requests_target("taxii-cti-publish", publish) is None
    assert legacy.act_target("taxii-cti-publish", "cti.publish_objects") is None
    intakes = {s: legacy.intake_target(s, c) for s, c in definitions.items()}
    requests = {s: legacy.requests_target(s, c) for s, c in definitions.items()}
    acts = [
        legacy.act_target(s, a)
        for s, c in definitions.items()
        for a in (c.connector.actions if c.connector is not None else {})
    ]
    assert sum(t is not None for t in intakes.values()) == 19
    assert intakes["databricks-lakehouse"] is None
    exabeam = intakes["exabeam"]
    assert exabeam is not None
    assert exabeam.notebook_id == "ueba/bronze-exabeam"
    taxii = intakes["taxii-cti"]
    assert taxii is not None
    assert taxii.notebook_id == "detection/bronze-taxii-cti"
    assert sum(t is not None for t in requests.values()) == 13
    assert len(acts) == 23
    assert all(a is not None for a in acts)
    targets = [*intakes.values(), *requests.values(), *acts]
    for target in targets:
        if target is None:
            continue
        assert NOTEBOOK_ID.fullmatch(target.notebook_id), target
        assert target.mapping() is not None
    by_kind = {t.kind for t in targets if t is not None}
    assert by_kind == {NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS, NotebookKind.ACT}
    endpoint = definitions["defender-endpoint"]
    target = legacy.connector_target("defender-endpoint", endpoint)
    assert target is not None
    assert target.notebook_id == "detection/bronze-defender-endpoint"
    lakehouse = legacy.connector_target("databricks-lakehouse", definitions["databricks-lakehouse"])
    assert lakehouse is not None
    assert lakehouse.notebook_id == "ueba/bronze-databricks-lakehouse-requests"
    tenable = legacy.connector_target("tenable", definitions["tenable"])
    assert tenable is not None
    assert tenable.capability is Capability.TICKETING


def test_ids_are_checked_against_the_contract_before_they_are_returned() -> None:
    """A slug that is a valid flow id but not a notebook stem maps to nothing."""
    assert legacy.Target(Capability.DETECTION, "Bad_Stem", NotebookKind.SILVER).mapping() is None
    assert legacy.Target(Capability.DETECTION, "silver--x", NotebookKind.SILVER).mapping() is None
    assert (
        legacy.flow_target(
            "odd--enrich", stage=FlowStage.ENRICH, source_id="servicenow-cmdb", decision_point=None
        )
        is None
    )
    assert (
        legacy.flow_target("x", stage=FlowStage.INGEST, source_id="sentinel", decision_point=None)
        is None
    )
    assert (
        legacy.flow_target("x", stage=FlowStage.NORMALISE, source_id="nosuch", decision_point=None)
        is None
    )
    for code in CODE_CONNECTORS:
        assert legacy.act_target(code, "pam.checkout") is None
        assert legacy.intake_target(code, None) is None
    good = legacy.Target(Capability.SANDBOX, "act-anyrun-sandbox-detonate", NotebookKind.ACT)
    mapping = good.mapping(3)
    assert mapping is not None
    assert LegacyMapping.model_validate(mapping.model_dump(by_alias=True)) == mapping


async def _resolve(client: httpx.AsyncClient, **params: str | int) -> httpx.Response:
    return await client.get("/notebooks/legacy", params=params)


async def test_resolve_flows(client: httpx.AsyncClient, world: AsyncSession) -> None:
    found = await _resolve(client, flowId="defender-xdr", version=2)
    assert found.status_code == 200, found.text
    assert found.json() == {
        "notebookId": "detection/silver-defender-xdr",
        "capability": "detection",
        "kind": "silver",
        "version": 2,
    }
    found = await _resolve(client, flowId="simple-detection")
    assert found.json()["notebookId"] == "detection/decide-detection-rules"
    assert found.json()["version"] is None
    found = await _resolve(client, flowId="cmdb-service-context")
    assert found.json()["notebookId"] == "ticketing/enrich-service-context"
    for params in ({"flowId": "defender-xdr", "version": 9}, {"flowId": "nosuch-flow"}):
        assert (await _resolve(client, **params)).status_code == 404, params


async def test_a_flow_no_notebook_continues(client: httpx.AsyncClient, world: AsyncSession) -> None:
    await add_flow(world, "odd--enrich", stage=FlowStage.ENRICH, source_id="servicenow-cmdb")
    await add_flow(world, "sentinel-ingest", stage=FlowStage.INGEST, source_id="sentinel")
    for flow_id in ("odd--enrich", "sentinel-ingest"):
        assert (await _resolve(client, flowId=flow_id)).status_code == 404, flow_id


async def test_resolve_connectors_and_actions(
    client: httpx.AsyncClient, world: AsyncSession
) -> None:
    """Not found: an action that is not the connector's, a version it lacks, a code
    connector (CyberArk, K3), the portal, a connector with no version in this database
    (Databricks) and an unknown product."""
    found = await _resolve(client, connectorId="defender-endpoint")
    assert found.status_code == 200, found.text
    assert found.json()["notebookId"] == "detection/bronze-defender-endpoint"
    assert found.json()["kind"] == "bronze_intake"
    found = await _resolve(
        client, connectorId="defender-endpoint", actionId="endpoint.isolate", version=1
    )
    assert found.json() == {
        "notebookId": "detection/act-defender-endpoint-endpoint-isolate",
        "capability": "detection",
        "kind": "act",
        "version": 1,
    }
    for params in (
        {"connectorId": "defender-endpoint", "actionId": "mail.purge"},
        {"connectorId": "defender-endpoint", "version": 7},
        {"connectorId": "cyberark"},
        {"connectorId": "portal"},
        {"connectorId": "databricks-lakehouse"},
        {"connectorId": "nosuch-product"},
    ):
        assert (await _resolve(client, **params)).status_code == 404, params


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"flowId": "sentinel", "connectorId": "sentinel"},
        {"flowId": "sentinel", "actionId": "endpoint.isolate"},
        {"flowId": "Not A Slug"},
        {"connectorId": "sentinel", "version": 0},
    ],
)
async def test_bad_queries_are_refused(
    client: httpx.AsyncClient, params: dict[str, str | int]
) -> None:
    assert (await _resolve(client, **params)).status_code == 422


async def test_who_may_resolve(
    client: httpx.AsyncClient, caller: Caller, world: AsyncSession
) -> None:
    for who, status in (("slead", 200), ("aweber", 200), ("rkeller", 403), ("sbrunner", 403)):
        caller.use(who)
        for params in ({"flowId": "sentinel"}, {"connectorId": "sentinel"}):
            response = await _resolve(client, **params)
            assert response.status_code == status, (who, params, response.text)
