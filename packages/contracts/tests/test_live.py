"""LIVE contract rules (LV-001): tags and the default ``testing`` exclusion, content tests
that report field names only, degraded versions and the rollback target."""

import json
import re

import pytest
from pydantic import BaseModel, ValidationError

from vibesoar_contracts import content_tests
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import (
    CANARY_DOMAIN_PATTERN,
    PromotionCheckName,
    PromotionRefusal,
    ScenarioFailure,
    ShadowFieldChange,
    ShadowRun,
)
from vibesoar_contracts.fixtures import (
    FLOW_V1,
    FLOW_V2_DEGRADED,
    FLOW_V3,
    SHADOW_RUN,
    VALID,
    Json,
)
from vibesoar_contracts.flows import FlowVersion, FlowVersionStatus, previous_prod_version
from vibesoar_contracts.routes import ROUTES
from vibesoar_contracts.tags import SYSTEM_TAGS, TESTING_TAG, Tag, TagCreate, TagKind
from vibesoar_contracts.tickets import TicketQuery


def test_testing_is_excluded_by_default_and_on_request_only() -> None:
    assert TicketQuery().excluded_tags == {TESTING_TAG}
    assert TicketQuery(exclude_tag=["third-party"]).excluded_tags == {TESTING_TAG, "third-party"}
    assert TicketQuery(include_testing=True).excluded_tags == frozenset()
    shown = TicketQuery(tag=[TESTING_TAG], include_testing=True)
    assert TESTING_TAG not in shown.excluded_tags


def test_the_query_cannot_ask_for_testing_items_without_the_switch() -> None:
    with pytest.raises(ValidationError, match="includeTesting"):
        TicketQuery(tag=[TESTING_TAG])


@pytest.mark.parametrize("tag_id", sorted(SYSTEM_TAGS))
def test_system_tag_ids_are_reserved(tag_id: str) -> None:
    with pytest.raises(ValidationError, match="reserved"):
        TagCreate(id=tag_id, label="x")
    with pytest.raises(ValidationError):
        Tag(id=tag_id, label="x", kind=TagKind.TEAM)


def test_tags_are_catalog_ids_never_free_text() -> None:
    for text in ("Client ACME AG", "jana.meier@bank.example", "203.0.113.47"):
        with pytest.raises(ValidationError):
            TicketQuery(tag=[text])


@pytest.mark.parametrize("model", [ScenarioFailure, ShadowFieldChange])
def test_run_reports_name_fields_never_values(model: type[BaseModel]) -> None:
    """Failures and diffs carry expectation IDs and camelCase field names only (NFR-07)."""
    for value in ("severity: high", "203.0.113.47", "Jana Meier", "entityRefs[0]"):
        body: Json = (
            {"expectationId": "work-item", "reason": "mismatch", "fields": [value]}
            if model is ScenarioFailure
            else {"field": value, "count": 1}
        )
        with pytest.raises(ValidationError):
            model.model_validate_json(json.dumps(body))


def test_a_shadow_diff_of_a_changed_severity_shows_the_field() -> None:
    run = ShadowRun.model_validate(SHADOW_RUN)
    assert [(c.field, c.count) for c in run.changed_fields] == [("severity", 2)]
    assert run.records == 54


def test_a_degraded_version_still_runs_in_prod() -> None:
    version = FlowVersion.model_validate(FLOW_V2_DEGRADED)
    assert version.status is FlowVersionStatus.DEGRADED
    assert version.environment.value == "PROD"


def test_the_rollback_target_is_the_last_good_version_in_prod() -> None:
    v1 = FlowVersion.model_validate({**FLOW_V1, "status": "retired", "environment": "none"})
    v2 = FlowVersion.model_validate(FLOW_V2_DEGRADED)
    v3 = FlowVersion.model_validate(FLOW_V3)
    assert previous_prod_version([v1, v2, v3]) == v1
    retired_after_a_failed_canary = FlowVersion.model_validate(
        {**FLOW_V2_DEGRADED, "status": "retired", "environment": "none"}
    )
    assert previous_prod_version([retired_after_a_failed_canary, v3]) is None
    restored = v1.model_copy(update={"restored_at": v2.promoted_at})
    later = FlowVersion.model_validate(
        {**FLOW_V1, "version": 4, "status": "retired", "environment": "none"}
    )
    assert previous_prod_version([restored, later]) == restored


def test_the_gate_lists_four_eyes_last_and_every_refusal_once() -> None:
    assert list(PromotionCheckName)[-1] is PromotionCheckName.FOUR_EYES
    assert len({r.value for r in PromotionRefusal}) == len(PromotionRefusal)


def test_canary_namespace_is_documentation_space_only() -> None:
    first, last = content_tests.CANARY_IP_RANGE
    assert first.startswith("198.51.100.")
    assert last.startswith("198.51.100.")
    assert re.match(CANARY_DOMAIN_PATTERN, "canary-xdr.example")
    assert not re.match(CANARY_DOMAIN_PATTERN, "canary-xdr.example.com")
    assert not re.match(CANARY_DOMAIN_PATTERN, "evil.canary-xdr.example")


def test_every_new_route_has_examples() -> None:
    new = {
        "listTags",
        "createTag",
        "updateTag",
        "addTicketTag",
        "removeTicketTag",
        "listFlowScenarios",
        "startFlowScenarioRuns",
        "listFlowScenarioRuns",
        "startFlowShadowRun",
        "listFlowShadowRuns",
        "getFlowPromotionGate",
        "rollbackFlow",
        "listAutomationScenarios",
        "startAutomationScenarioRuns",
        "listAutomationScenarioRuns",
        "listCanaryRuns",
        "getCanaryOverview",
    }
    assert new <= {r.operation_id for r in ROUTES}
    for route in ROUTES:
        if route.operation_id in new and route.body is not None:
            assert issubclass(route.body, ContractModel)
            assert VALID[route.body]
