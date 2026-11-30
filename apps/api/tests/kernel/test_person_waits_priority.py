"""AN-101: every other job a request defers and a page then polls carries
``PERSON_WAITS_PRIORITY``: above the periodic jobs, below the action runs.

Each of the API's deferrals runs against a recording session: the statement binds the
priority, and the value it binds is the kernel's. The reported-mail intake
(``signals.intake``) is left at procrastinate's default on purpose: no page waits for it, and
a reporting campaign must not push the detection pollers back.
"""

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Final, cast

import pytest
from sqlalchemy import TextClause
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity import attachments
from vibesoar_api.connector_content import lifecycle as connector_content
from vibesoar_api.firewall import assessment
from vibesoar_api.flows import service as flows
from vibesoar_api.identity import decisions as identity_decisions
from vibesoar_api.kernel.queue import ACTION_RUN_PRIORITY, PERSON_WAITS_PRIORITY
from vibesoar_api.notebooks import sync as notebooks
from vibesoar_contracts.flows import DecisionPoint

SHA256: Final = "0" * 64


@dataclass
class RecordingSession:
    """Records what a deferral executes; a deferral needs a savepoint and one statement."""

    executed: list[tuple[str, Mapping[str, object]]] = field(default_factory=list)

    @asynccontextmanager
    async def begin_nested(self) -> AsyncIterator[None]:
        yield

    async def execute(self, statement: TextClause, params: Mapping[str, object]) -> None:
        self.executed.append((statement.text, params))


Deferral = Callable[[AsyncSession], Awaitable[None]]

DEFERRALS: Final[dict[str, Deferral]] = {
    "attachment scan": lambda s: attachments.defer_scan(s, uuid.uuid4(), SHA256),
    "connector content tests": lambda s: connector_content.defer(
        s, connector_content.TEST_TASK, [uuid.uuid4()]
    ),
    "firewall assessment": lambda s: assessment.queue(
        s, assessment.ASSESS_TASK, "firewall-assess-changes", {}
    ),
    "flow test run": lambda s: flows.defer(s, flows.TEST_TASK, "flow-test:probe", {}),
    "identity decision": lambda s: identity_decisions.defer(s, next(iter(DecisionPoint))),
    "notebook test run": lambda s: notebooks.defer(
        s, notebooks.TEST_TASK, "notebook-test:probe", {}
    ),
}


@pytest.mark.parametrize("deferral", sorted(DEFERRALS))
async def test_a_job_a_person_waits_for_carries_the_priority(deferral: str) -> None:
    session = RecordingSession()
    await DEFERRALS[deferral](cast(AsyncSession, session))
    [(statement, params)] = session.executed
    assert ":priority" in statement
    assert params["priority"] == PERSON_WAITS_PRIORITY


def test_the_priorities_keep_containment_first() -> None:
    assert 0 < PERSON_WAITS_PRIORITY < ACTION_RUN_PRIORITY
