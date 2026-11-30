"""In-memory connectors for sources that have no product mock: file activity, HR, UEBA."""

from collections.abc import Mapping
from datetime import UTC, datetime

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorUnavailableError,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connectors_mock import build_suite, run_scenario
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, ConnectorState

SCENARIO_START = datetime(2026, 10, 27, 7, 31, tzinfo=UTC)
"""A Tuesday, 08:31 in Zurich: the demo morning."""
NOW = datetime(2026, 10, 27, 8, 1, tzinfo=UTC)
"""Half an hour later, when UEBA scores."""

Items = list[dict[str, JsonValue]]


class QueryConnector:
    """A connector that answers fixed query kinds. ``answers[kind]`` is the item list."""

    def __init__(
        self,
        connector_id: str,
        answers: Mapping[str, Items],
        *,
        capability: Capability = Capability.UEBA,
        fail: bool = False,
    ) -> None:
        self.connector_id = connector_id
        self.answers = dict(answers)
        self.capability = capability
        self.fail = fail
        self.queries: list[tuple[str, dict[str, JsonValue]]] = []

    async def describe(self) -> ConnectorDescription:
        return ConnectorDescription(
            id=self.connector_id,
            product=f"Fake {self.connector_id}",
            capabilities=[self.capability],
            query_kinds=sorted(self.answers),
        )

    async def health(self) -> HealthReport:
        return HealthReport(state=ConnectorState.OK)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return []

    async def fetch_inventory(self) -> list[InventoryItem]:
        return []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        self.queries.append((kind, dict(params)))
        if self.fail:
            msg = "HTTP 500"
            raise ConnectorUnavailableError(msg)
        if kind not in self.answers:
            msg = "HTTP 404"
            raise PermanentConnectorError(msg)
        user = params.get("userId")
        items = [i for i in self.answers[kind] if user is None or i.get("userId") == user]
        return QueryResult(kind=kind, items=items)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        msg = "no actions"
        raise PermanentConnectorError(msg)


async def demo_suite() -> MockSuite:
    """The mocks after the SEC-INC-48213 replay."""
    suite = build_suite(now=lambda: NOW)
    await run_scenario("sec-inc-48213", suite=suite, start=SCENARIO_START)
    return suite


def file_activity(per_user: Mapping[str, int], days: int = 5) -> QueryConnector:
    """Ordinary file activity: the same number of files every working day."""
    items: Items = [
        {"userId": user, "day": f"2026-10-{20 + d:02d}", "filesRead": count}
        for user, count in per_user.items()
        for d in range(days)
    ]
    return QueryConnector("file-audit", {"file_activity": items}, capability=Capability.DETECTION)


def hr_source(items: Items) -> QueryConnector:
    return QueryConnector("hr-system", {"hr_signals": items}, capability=Capability.IDENTITY)
