"""NB-025: a notebook version's ``replay`` check comes from its own test run. NB-016's
notebook test job replays the declared requests inside the test run and records only the
run; the connector worker also records a ``connector_checks`` row, which is honoured as
it is."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Final

from vibesoar_api.notebooks.facts import replay_check
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorTestEnvironment,
)
from vibesoar_db import models as db
from vibesoar_policy.connectors import CheckFacts

T0: Final = datetime(2026, 11, 7, 9, 0, tzinfo=UTC)
COMPILED: Final = "b2" * 32
OLDER: Final = "c3" * 32
REPLAY: Final = ConnectorCheckKind.REPLAY
SYNC: Final = (
    CheckFacts(ConnectorCheckKind.SCHEMA, True, None),
    CheckFacts(ConnectorCheckKind.COMPILE, True, COMPILED),
    CheckFacts(ConnectorCheckKind.KINDS, True, COMPILED),
    CheckFacts(ConnectorCheckKind.GUARDRAILS, True, COMPILED),
)


def version() -> db.ConnectorVersion:
    return db.ConnectorVersion(
        id=uuid.uuid4(), connector_id="detection--bronze-defender-xdr", compiled_sha256=COMPILED
    )


def run(
    row: db.ConnectorVersion,
    status: ConnectorRunStatus = ConnectorRunStatus.PASSED,
    *,
    minutes: int = 0,
    compiled: str = COMPILED,
    failed: int = 0,
    environment: ConnectorTestEnvironment = ConnectorTestEnvironment.TEST,
    version_id: uuid.UUID | None = None,
) -> db.ConnectorTestRun:
    started = T0 + timedelta(minutes=minutes)
    return db.ConnectorTestRun(
        id=uuid.uuid4(),
        version_id=version_id or row.id,
        environment=environment,
        status=status,
        compiled_sha256=compiled,
        tests_failed=failed,
        started_at=started,
        finished_at=None if status is ConnectorRunStatus.RUNNING else started,
    )


def test_a_passed_run_of_this_version_gives_the_replay_check() -> None:
    row = version()
    assert replay_check(row, [run(row)], SYNC) == CheckFacts(REPLAY, True, COMPILED)


def test_a_failed_errored_or_unfinished_newest_run_gives_none() -> None:
    """A passed run with a failed test (never written so) is not counted either. An
    unfinished newer run leaves the newest finished one."""
    row = version()
    for status in (ConnectorRunStatus.FAILED, ConnectorRunStatus.ERROR):
        assert replay_check(row, [run(row), run(row, status, minutes=5)], SYNC) is None
    assert replay_check(row, [run(row, ConnectorRunStatus.RUNNING)], SYNC) is None
    assert replay_check(row, [run(row, failed=1)], SYNC) is None
    assert replay_check(row, [run(row), run(row, ConnectorRunStatus.RUNNING, minutes=5)], SYNC)


def test_a_run_of_another_hash_version_or_of_prod_gives_none() -> None:
    row = version()
    assert replay_check(row, [run(row, compiled=OLDER)], SYNC) is None
    assert replay_check(row, [run(row, version_id=uuid.uuid4())], SYNC) is None
    prod = run(row, environment=ConnectorTestEnvironment.PROD)
    assert replay_check(row, [prod], SYNC) is None
    assert replay_check(row, [], SYNC) is None
    uncompiled = db.ConnectorVersion(id=row.id, connector_id=row.connector_id)
    assert replay_check(uncompiled, [run(row)], SYNC) is None


def test_a_recorded_replay_check_is_honoured() -> None:
    """The recorded failure stands, a recorded pass gets no second check, and a replay row
    of an older hash is not this version's: the run's check counts."""
    row = version()
    recorded_failure = (*SYNC, CheckFacts(REPLAY, False, COMPILED))
    assert replay_check(row, [run(row)], recorded_failure) is None
    recorded_pass = (*SYNC, CheckFacts(REPLAY, True, COMPILED))
    assert replay_check(row, [run(row)], recorded_pass) is None
    older = (*SYNC, CheckFacts(REPLAY, False, OLDER))
    assert replay_check(row, [run(row)], older) == CheckFacts(REPLAY, True, COMPILED)
