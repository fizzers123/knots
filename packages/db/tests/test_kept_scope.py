"""A request's kept scope outlives its transactions, never the request (``keep_scope``, FT-080).

The settings are ``set_config(..., true)``: they end with the transaction. A request goes on
after ``commit()`` (FT-002) and ``rollback()`` (an audited refusal), so the scope it keeps
is set again at the start of every later top-level transaction of its session, never in a
savepoint, never in another session, and never after :func:`end_kept_scope`, which the
request's session dependency calls when the request ends.

The SQLite tests record the ``set_config`` calls (a Python function stands in for
PostgreSQL's) and run without a database server; the PostgreSQL test reads the settings
back after a real commit and a real rollback.
"""

import sqlite3
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, event, func, select, text
from sqlalchemy.orm import Session

from vibesoar_db.outbox import ACTOR_SETTING as ACTOR
from vibesoar_db.rls import (
    MAX_CLASSIFICATION,
    SYSTEM_SCOPE,
    TICKET_GRANTS,
    apply_system_scope_sync,
    end_kept_scope,
    keep_scope,
    kept_scope,
    restore_kept_scope,
    system_writes_sync,
)

PERSON = {
    MAX_CLASSIFICATION: "confidential",
    TICKET_GRANTS: "SEC-INC-48213",
    SYSTEM_SCOPE: "",
    ACTOR: "rkeller",
}

type Calls = list[tuple[str, str]]


@pytest.fixture
def recorded() -> Iterator[tuple[Engine, Calls]]:
    calls: Calls = []
    engine = create_engine("sqlite://")

    def set_config(name: str, value: str, _local: int) -> str:
        calls.append((name, value))
        return value

    @event.listens_for(engine, "connect")
    def _functions(dbapi: sqlite3.Connection, _record: object) -> None:
        dbapi.create_function("set_config", 3, set_config)

    yield engine, calls
    engine.dispose()


@pytest.fixture
def settings() -> Iterator[tuple[Engine, dict[str, str]]]:
    """``set_config`` and ``current_setting`` over one dict (no transactions)."""
    values: dict[str, str] = {}
    engine = create_engine("sqlite://")

    def set_config(name: str, value: str, _local: int) -> str:
        values[name] = value
        return value

    def current_setting(name: str, _missing_ok: int) -> str | None:
        return values.get(name)

    @event.listens_for(engine, "connect")
    def _functions(dbapi: sqlite3.Connection, _record: object) -> None:
        dbapi.create_function("set_config", 3, set_config)
        dbapi.create_function("current_setting", 2, current_setting)

    yield engine, values
    engine.dispose()


def _person(calls: Calls) -> list[Calls]:
    """The calls split into runs of the four person settings."""
    runs: list[Calls] = []
    for index in range(0, len(calls), 4):
        runs.append(sorted(calls[index : index + 4]))
    return runs


def test_an_unscoped_session_sets_nothing(recorded: tuple[Engine, Calls]) -> None:
    engine, calls = recorded
    with Session(engine) as s:
        s.execute(text("SELECT 1"))
        s.commit()
        s.execute(text("SELECT 1"))
    assert calls == []
    assert kept_scope(Session(engine)) is None


def test_the_scope_comes_back_after_commit_and_rollback(recorded: tuple[Engine, Calls]) -> None:
    engine, calls = recorded
    with Session(engine) as s:
        s.execute(text("SELECT 1"))
        keep_scope(s, PERSON)
        assert calls == [], "keep_scope never sets the current transaction"
        s.commit()
        s.execute(text("SELECT 1"))
        s.rollback()
        s.execute(text("SELECT 1"))
        s.commit()
    expected = sorted(PERSON.items())
    assert _person(calls) == [expected, expected]


def test_an_ended_scope_is_never_set_again(recorded: tuple[Engine, Calls]) -> None:
    """The request ended: the same session starts its next transactions unscoped. Until
    then, still in the request, the person is set again; ending twice is idempotent."""
    engine, calls = recorded
    with Session(engine) as s:
        keep_scope(s, PERSON)
        s.commit()
        s.execute(text("SELECT 1"))
        end_kept_scope(s)
        assert kept_scope(s) is None
        s.commit()
        s.execute(text("SELECT 1"))
        s.rollback()
        s.execute(text("SELECT 1"))
        end_kept_scope(s)
    assert _person(calls) == [sorted(PERSON.items())]


def test_a_savepoint_never_sets_the_scope_again(recorded: tuple[Engine, Calls]) -> None:
    """A system scope switched on inside a savepoint must still end with it."""
    engine, calls = recorded
    with Session(engine) as s:
        keep_scope(s, PERSON)
        s.execute(text("SELECT 1"))
        calls.clear()
        savepoint = s.begin_nested()
        apply_system_scope_sync(s)
        savepoint.rollback()
    assert calls == [
        (MAX_CLASSIFICATION, "cid"),
        (TICKET_GRANTS, ""),
        (SYSTEM_SCOPE, "on"),
    ], "only the system scope, set by hand inside the savepoint"


def test_a_system_scope_is_never_kept(recorded: tuple[Engine, Calls]) -> None:
    engine, calls = recorded
    with Session(engine) as s:
        keep_scope(s, PERSON)
        s.execute(text("SELECT 1"))
        apply_system_scope_sync(s)
        s.commit()
        calls.clear()
        s.execute(text("SELECT 1"))
    assert _person(calls) == [sorted(PERSON.items())], "the next transaction: the person again"


def test_the_scope_is_the_sessions_own(recorded: tuple[Engine, Calls]) -> None:
    engine, calls = recorded
    with Session(engine) as scoped, Session(engine) as other:
        keep_scope(scoped, PERSON)
        other.execute(text("SELECT 1"))
        other.commit()
        other.execute(text("SELECT 1"))
    assert calls == []


def test_a_saved_scope_is_restored(recorded: tuple[Engine, Calls]) -> None:
    """``access_simulation`` scopes the transaction to simulated people, then gives the
    request its own scope back, also for the transactions after its next commit."""
    engine, calls = recorded
    with Session(engine) as s:
        keep_scope(s, PERSON)
        saved = kept_scope(s)
        keep_scope(s, {**PERSON, ACTOR: "simulated", MAX_CLASSIFICATION: "cid"})
        restore_kept_scope(s, saved)
        s.execute(text("SELECT 1"))
        assert _person(calls) == [sorted(PERSON.items())]
        restore_kept_scope(s, None)
        assert kept_scope(s) is None
        s.commit()
        calls.clear()
        s.execute(text("SELECT 1"))
    assert calls == []


def test_postgres_keeps_the_scope_over_commit_and_rollback(engine: Engine) -> None:
    def settings(s: Session) -> dict[str, str | None]:
        return {
            name: s.scalar(select(func.current_setting(name, True)))
            for name in (MAX_CLASSIFICATION, TICKET_GRANTS, SYSTEM_SCOPE, ACTOR)
        }

    with Session(engine) as s:
        for name, value in PERSON.items():
            s.execute(select(func.set_config(name, value, True)))
        keep_scope(s, PERSON)
        assert settings(s) == PERSON
        s.commit()
        assert settings(s) == PERSON, "after a commit"
        s.rollback()
        assert settings(s) == PERSON, "after a rollback"
        with s.begin_nested():
            apply_system_scope_sync(s)
            assert settings(s)[SYSTEM_SCOPE] == "on"
        s.rollback()
        assert settings(s) == PERSON, "a system scope ends with its transaction"
        end_kept_scope(s)
        assert settings(s) == PERSON, "the current transaction keeps its own settings"
        s.commit()
        assert set(settings(s).values()) <= {None, ""}, "after the request: unscoped"
    with Session(engine) as other:
        assert other.scalar(select(func.current_setting(ACTOR, True))) in {None, ""}


def _fails_in_system_writes(s: Session) -> None:
    with system_writes_sync(s):
        s.execute(text("CREATE TEMPORARY TABLE ft080_probe (id int)"))
        raise RuntimeError


def test_postgres_system_writes_end_with_their_savepoint(engine: Engine) -> None:
    """A released savepoint keeps its settings in the transaction: ``system_writes`` sets
    the person's back before it is released, on an error the savepoint goes with its
    writes, and the next transaction starts in the person's scope, never the system's."""

    def settings(s: Session) -> dict[str, str | None]:
        return {
            name: s.scalar(select(func.current_setting(name, True)))
            for name in (MAX_CLASSIFICATION, TICKET_GRANTS, SYSTEM_SCOPE, ACTOR)
        }

    with Session(engine) as s:
        for name, value in PERSON.items():
            s.execute(select(func.set_config(name, value, True)))
        keep_scope(s, PERSON)
        with system_writes_sync(s):
            assert settings(s)[SYSTEM_SCOPE] == "on"
            assert settings(s)[ACTOR] == "rkeller"
        assert settings(s) == PERSON, "set back before the savepoint was released"
        with pytest.raises(RuntimeError):
            _fails_in_system_writes(s)
        assert settings(s) == PERSON, "rolled back with the savepoint"
        assert s.scalar(text("SELECT to_regclass('pg_temp.ft080_probe')")) is None
        s.commit()
        assert settings(s) == PERSON, "the next transaction: the person, not the system"


def test_system_writes_give_the_person_back(settings: tuple[Engine, dict[str, str]]) -> None:
    """KNOTS' bookkeeping inside a person's transaction: system scope for the block, then
    the person's settings again before the savepoint is released (a released savepoint
    keeps its settings), the declared actor never touched, nothing new kept. The
    transaction starts in the person's scope."""
    engine, values = settings
    with Session(engine) as s:
        keep_scope(s, PERSON)
        s.execute(text("SELECT 1"))
        assert values == PERSON
        kept = kept_scope(s)
        with system_writes_sync(s):
            assert values == {
                **PERSON,
                MAX_CLASSIFICATION: "cid",
                TICKET_GRANTS: "",
                SYSTEM_SCOPE: "on",
            }
        assert values == PERSON
        assert kept_scope(s) is kept


def test_system_writes_set_an_unset_scope_back_as_unset(
    settings: tuple[Engine, dict[str, str]],
) -> None:
    engine, values = settings
    with Session(engine) as s, system_writes_sync(s):
        assert values[SYSTEM_SCOPE] == "on"
    assert values == {MAX_CLASSIFICATION: "internal", TICKET_GRANTS: "", SYSTEM_SCOPE: ""}
