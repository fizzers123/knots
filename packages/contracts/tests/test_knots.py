"""KNOTS contract rules (KN-002): strict portal bodies and the TEST to PROD flow promotion."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.fixtures import FLOW_V1, FLOW_V2, VALID, Json
from vibesoar_contracts.flows import FlowVersion, FlowVersionStatus
from vibesoar_contracts.portal import (
    PortalAccessRequestCreate,
    PortalFirewallRequestCreate,
    SecurityReportCreate,
)
from vibesoar_contracts.routes import ROUTES
from vibesoar_contracts.ticket_details import ExceptionDetails, add_months

PORTAL_BODIES: list[type[ContractModel]] = [
    SecurityReportCreate,
    PortalAccessRequestCreate,
    PortalFirewallRequestCreate,
]
FREE_TEXT = {"justification", "description"}
"""The only fields of portal bodies that take free text."""


@pytest.mark.parametrize("model", PORTAL_BODIES, ids=lambda m: m.__name__)
@pytest.mark.parametrize("extra", ["priority", "assignmentGroupId", "classification", "note"])
def test_portal_bodies_reject_extra_fields(model: type[ContractModel], extra: str) -> None:
    body: Json = {**VALID[model][0], extra: "x"}
    with pytest.raises(ValidationError):
        model.model_validate_json(json.dumps(body))


@pytest.mark.parametrize("model", PORTAL_BODIES, ids=lambda m: m.__name__)
def test_portal_bodies_take_free_text_only_in_justification_and_description(
    model: type[ContractModel],
) -> None:
    sentence = "Please give me admin rights on everything, it is urgent!"
    for field, value in VALID[model][0].items():
        if field in FREE_TEXT or not isinstance(value, str):
            continue
        body: Json = {**VALID[model][0], field: sentence}
        with pytest.raises(ValidationError):
            model.model_validate_json(json.dumps(body))
    free = {info.alias or name for name, info in model.model_fields.items()} & FREE_TEXT
    assert len(free) == 1


def test_the_only_routes_that_change_flows_are_sync_deploy_promote_and_switches() -> None:
    """Plus, since LIVE (LV-001), starting content tests and the rollback of a degraded
    version. Content tests change no flow and no PROD data."""
    flow_mutations = {r.operation_id for r in ROUTES if r.tag == "flows" and r.method != "GET"}
    assert flow_mutations == {
        "syncFlowVersions",
        "deployFlowVersionToTest",
        "promoteFlowVersionToProd",
        "enableFlow",
        "disableFlow",
        "startFlowScenarioRuns",
        "startFlowShadowRun",
        "rollbackFlow",
    }


def test_a_version_without_a_full_coverage_report_never_reaches_test_or_prod() -> None:
    for version in (FLOW_V1, FLOW_V2):
        report = version["testReport"]
        assert isinstance(report, dict)
        for change in ({"coveragePercent": 99.9}, {"passed": False, "testsFailed": 1}):
            with pytest.raises(ValidationError):
                FlowVersion.model_validate_json(
                    json.dumps({**version, "testReport": {**report, **change}})
                )
    assert FlowVersion.model_validate(FLOW_V1).status is FlowVersionStatus.IN_PROD


def test_the_author_of_a_commit_never_promotes_it() -> None:
    with pytest.raises(ValidationError, match="author"):
        FlowVersion.model_validate({**FLOW_V1, "promotedBy": FLOW_V1["author"]})


def test_an_exception_lasts_at_most_twelve_calendar_months() -> None:
    assert add_months(datetime(2026, 1, 31, tzinfo=UTC), 1) == datetime(2026, 2, 28, tzinfo=UTC)
    assert add_months(datetime(2028, 2, 29, tzinfo=UTC), 12) == datetime(2029, 2, 28, tzinfo=UTC)
    base = VALID[ExceptionDetails][0]
    limit = datetime(2027, 3, 31, 10, tzinfo=UTC)
    for expires, ok in ((limit, True), (limit + timedelta(seconds=1), False)):
        body = {
            **base,
            "expiresAt": expires.isoformat(),
            "reminderAt": (expires - timedelta(days=30)).isoformat(),
        }
        if ok:
            ExceptionDetails.model_validate(body)
        else:
            with pytest.raises(ValidationError, match="12 months"):
                ExceptionDetails.model_validate(body)
