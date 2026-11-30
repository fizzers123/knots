"""HTTP routes of automation rules. Paths, operation ids and models come from the contract."""

from typing import Annotated

from fastapi import APIRouter, Path, Query

from vibesoar_api.automations import service
from vibesoar_api.flows.routes import TEST_RUN as TEST_RUN_LIMIT
from vibesoar_api.flows.routes import LimiterDep, RepositoryDep, SettingsDep
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.automations import AutomationRule, AutomationRun, AutomationToggle
from vibesoar_contracts.common import Page, PageQuery
from vibesoar_contracts.content_tests import (
    FlowScenario,
    ScenarioRun,
    ScenarioRunCreate,
    ScenarioRunQuery,
)
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

RuleIdPath = Annotated[Slug, Path(alias="automationId")]


@contract_route(router, "listAutomationRules")
async def list_automation_rules(
    session: SessionDep, principal: PrincipalDep
) -> list[AutomationRule]:
    return await service.list_rules(session, principal)


@contract_route(router, "getAutomationRule")
async def get_automation_rule(
    rule_id: RuleIdPath, session: SessionDep, principal: PrincipalDep
) -> AutomationRule:
    return await service.get_rule(session, principal, rule_id)


@contract_route(router, "enableAutomationRule")
async def enable_automation_rule(
    rule_id: RuleIdPath,
    body: AutomationToggle,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> AutomationRule:
    return await service.enable(session, principal, rule_id, body, now)


@contract_route(router, "disableAutomationRule")
async def disable_automation_rule(
    rule_id: RuleIdPath,
    body: AutomationToggle,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> AutomationRule:
    return await service.disable(session, principal, rule_id, body, now)


@contract_route(router, "listAutomationRuns")
async def list_automation_runs(
    rule_id: RuleIdPath,
    query: Annotated[PageQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[AutomationRun]:
    return await service.list_runs(session, principal, rule_id, query, now)


@contract_route(router, "listAutomationScenarios")
async def list_automation_scenarios(
    rule_id: RuleIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    repository: RepositoryDep,
    settings: SettingsDep,
) -> list[FlowScenario]:
    return await service.list_scenarios(session, principal, rule_id, repository, settings)


@contract_route(router, "startAutomationScenarioRuns")
async def start_automation_scenario_runs(
    rule_id: RuleIdPath,
    body: ScenarioRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> list[ScenarioRun]:
    limiter.check(principal.user_id, TEST_RUN_LIMIT)
    return await service.start_scenario_runs(
        session, principal, rule_id, body, repository, settings, now
    )


@contract_route(router, "listAutomationScenarioRuns")
async def list_automation_scenario_runs(
    rule_id: RuleIdPath,
    query: Annotated[ScenarioRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[ScenarioRun]:
    return await service.list_scenario_runs(session, principal, rule_id, query)
