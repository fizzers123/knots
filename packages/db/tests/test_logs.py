"""AN-080: the one value-free log setup of every KNOTS process (``vibesoar_db.logs``).

Each test plants a marker value where a library or our own code would print it (a message
argument, an exception's text, a repr, a job's arguments) and reads every line the root
handler wrote: the marker appears in none, and the line still names what failed by class,
SQLSTATE and reason code.
"""

import asyncio
import gc
import io
import json
import logging
import os
import secrets
import socket
import sys
import threading
import warnings
from collections.abc import Callable, Iterator
from enum import StrEnum
from typing import cast

import psycopg
import pytest
import structlog
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.pool import QueuePool

from vibesoar_db.logs import (
    QUIET_LEVELS,
    StartupReason,
    ValueFreeFormatter,
    configure_process_logging,
    error_fields,
    install_loop_handler,
    reason_code,
    register_reasons,
    sqlstate,
)
from vibesoar_db.settings import (
    DatabaseUrlError,
    DatabaseUrlRefusal,
    DbSettings,
    check_database_url,
)

MARKER = f"cid-an080-{secrets.token_hex(6)}"
"""Stands for what may not reach a log: a password, a row value, a client name."""

type Line = dict[str, object]
type Lines = Callable[[], list[Line]]


@pytest.fixture
def lines() -> Iterator[Lines]:
    """The process setup, writing into a buffer; everything it changed is put back."""
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    saved_levels = {name: logging.getLogger(name).level for name in QUIET_LEVELS}
    saved_hooks = (sys.excepthook, threading.excepthook, logging.raiseExceptions)
    stream = io.StringIO()
    configure_process_logging(stream=stream)
    try:
        yield lambda: [json.loads(raw) for raw in stream.getvalue().splitlines()]
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)
        for name, level in saved_levels.items():
            logging.getLogger(name).setLevel(level)
        sys.excepthook, threading.excepthook, logging.raiseExceptions = saved_hooks
        logging.captureWarnings(False)
        structlog.reset_defaults()
        register_reasons({})


def _clean(found: list[Line]) -> None:
    assert found, "nothing was logged"
    leaks = [line for line in found if MARKER in json.dumps(line)]
    assert leaks == [], leaks
    for banner in ("Traceback", 'File "'):
        assert not [line for line in found if banner in json.dumps(line)], banner


def _raised(error: BaseException) -> BaseException:
    try:
        raise error
    except BaseException as caught:
        return caught


def test_a_librarys_message_keeps_neither_its_arguments_nor_its_text(lines: Lines) -> None:
    library = logging.getLogger("somelibrary.client")
    library.warning(f"request for {MARKER} failed")
    library.error("request for %s failed", MARKER, exc_info=_raised(ValueError(MARKER)))
    found = lines()
    _clean(found)
    first, second = found
    assert (first["event"], first["level"], first["logger"]) == (
        "withheld",
        "warning",
        "somelibrary.client",
    )
    assert second["event"] == "withheld"
    assert second["error"] == "ValueError"
    assert second["chain"] == ["builtins.ValueError"]
    assert isinstance(second["at"], str)
    assert second["at"].endswith(f":{second['at'].rsplit(':', 1)[1]}")


def test_a_known_library_template_is_shown_without_its_arguments(lines: Lines) -> None:
    error = psycopg.OperationalError(
        f'connection to server at "{MARKER}.example", port 5432 failed: Connection refused'
    )
    logging.getLogger("psycopg.pool").warning("error connecting in %r: %s", MARKER, error)
    (line,) = lines()
    _clean([line])
    assert line["event"] == "error connecting in %r: %s"
    assert line["error"] == "OperationalError"
    assert line["reason"] == StartupReason.DATABASE_UNREACHABLE.value


def test_procrastinates_job_failure_carries_the_task_name_and_job_id_only(
    lines: Lines,
) -> None:
    job = {
        "id": 42,
        "task_name": "vibesoar.an080.fails",
        "task_kwargs": {"value": MARKER},
        "call_string": f"vibesoar.an080.fails[42](value='{MARKER}')",
    }
    logging.getLogger("procrastinate.worker").error(
        f"Job {job['call_string']} ended with status: Error, - Result: {MARKER}",
        exc_info=_raised(RuntimeError(MARKER)),
        extra={"action": "job_error", "job": job, "worker": {"job_id": 42}, "result": MARKER},
    )
    (line,) = lines()
    _clean([line])
    assert line["event"] == "job_error"
    assert line["job_id"] == 42
    assert line["task"] == "vibesoar.an080.fails"
    assert line["error"] == "RuntimeError"
    assert set(line) <= {
        "timestamp",
        "level",
        "logger",
        "event",
        "at",
        "job_id",
        "task",
        "error",
        "chain",
        "frames",
        "sqlstate",
        "reason",
    }


def test_our_own_lines_keep_their_fields_and_lose_the_exception_text(lines: Lines) -> None:
    log = structlog.get_logger("vibesoar.an080")
    try:
        raise KeyError(MARKER)
    except KeyError:
        log.exception("lookup failed", ticket_id="SEC-INC-48213", attempt=2)
    logging.getLogger("vibesoar_api.an080").warning(
        "access sweep failed", extra={"error_type": "KeyError"}
    )
    found = lines()
    _clean(found)
    ours, stdlib = found
    assert ours["event"] == "lookup failed"
    assert (ours["ticket_id"], ours["attempt"], ours["logger"]) == (
        "SEC-INC-48213",
        2,
        "vibesoar.an080",
    )
    assert ours["error"] == "KeyError"
    assert ours["chain"] == ["builtins.KeyError"]
    assert (stdlib["event"], stdlib["error_type"]) == ("access sweep failed", "KeyError")


def test_an_exception_passed_as_a_field_is_named_by_its_class(lines: Lines) -> None:
    structlog.get_logger("vibesoar.an080").warning("probe failed", error=ValueError(MARKER))
    (line,) = lines()
    _clean([line])
    assert line["error"] == "ValueError"


def test_a_python_warning_is_withheld(lines: Lines) -> None:
    warnings.warn(f"deprecated call with {MARKER}", UserWarning, stacklevel=1)
    (line,) = lines()
    _clean([line])
    assert (line["logger"], line["event"]) == ("py.warnings", "withheld")


def test_a_record_that_fails_to_format_reports_no_arguments(lines: Lines) -> None:
    logging.getLogger("vibesoar.an080").error("two %s %s", MARKER)
    (line,) = lines()
    _clean([line])
    assert line["event"] == "unformattable"


def test_a_line_is_one_json_object_even_for_multi_line_messages() -> None:
    record = logging.LogRecord("vibesoar.an080", logging.INFO, __file__, 1, "a\nb", (), None)
    rendered = ValueFreeFormatter().format(record)
    assert "\n" not in rendered
    assert json.loads(rendered)["event"] == "a\nb"


class _FailingConnection:
    """A DBAPI connection whose reset and close fail with the driver's text."""

    def __repr__(self) -> str:
        return f"<connection user={MARKER}>"

    def rollback(self) -> None:
        raise RuntimeError(f"DETAIL: Key (k)=({MARKER}) already exists")

    def close(self) -> None:
        raise RuntimeError(f"closing {MARKER}")

    def cursor(self) -> None:
        raise RuntimeError(MARKER)


def test_the_pools_reset_and_close_errors_keep_no_driver_text(lines: Lines) -> None:
    """After a failed reset the pool terminates the connection (closes it when it cannot)."""

    def creator() -> DBAPIConnection:
        return cast("DBAPIConnection", _FailingConnection())

    pool = QueuePool(creator, reset_on_return="rollback", pre_ping=False)
    pool.connect().close()
    found = [line for line in lines() if str(line["logger"]).startswith("sqlalchemy.pool")]
    _clean(found)
    events = {str(line["event"]) for line in found}
    assert "Exception during reset or similar" in events
    assert events & {"Exception closing connection %r", "Exception terminating connection %r"}
    assert all(line["error"] == "RuntimeError" for line in found)


def _raise_marker(value: str) -> None:
    raise ValueError(value)


async def _boom(value: str) -> None:
    raise ValueError(value)


def test_a_failed_fire_and_forget_task_and_callback_log_their_class_only(lines: Lines) -> None:
    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        install_loop_handler(loop)
        loose = asyncio.create_task(_boom(MARKER))
        await asyncio.sleep(0.01)
        del loose
        gc.collect()
        loop.call_soon(_raise_marker, MARKER)
        await asyncio.sleep(0.01)

    asyncio.run(scenario())
    found = [line for line in lines() if line["event"] == "background task failed"]
    _clean(found)
    assert sorted(str(line["kind"]) for line in found) == ["callback", "task"]
    assert all(line["error"] == "ValueError" for line in found)


def test_without_the_handler_asyncios_own_line_is_withheld(lines: Lines) -> None:
    async def scenario() -> None:
        asyncio.get_running_loop().call_soon(_raise_marker, MARKER)
        await asyncio.sleep(0.01)

    asyncio.run(scenario())
    (line,) = [line for line in lines() if line["logger"] == "asyncio"]
    _clean([line])
    assert (line["event"], line["error"]) == ("withheld", "ValueError")


class _Refusal(StrEnum):
    CLOSED = "an080_closed"


class _RefusedError(RuntimeError):
    def __init__(self, reason: _Refusal, text: str) -> None:
        self.reason = reason
        super().__init__(text)


def test_an_uncaught_error_is_logged_by_class_and_reason_code(lines: Lines) -> None:
    error = _raised(_RefusedError(_Refusal.CLOSED, MARKER))
    sys.excepthook(type(error), error, error.__traceback__)
    (line,) = lines()
    _clean([line])
    assert (line["event"], line["level"]) == ("uncaught error", "critical")
    assert line["error"] == "_RefusedError"
    assert line["reason"] == "an080_closed"


def test_an_uncaught_thread_error_is_logged_by_class(lines: Lines) -> None:
    def fails() -> None:
        raise ValueError(MARKER)

    thread = threading.Thread(target=fails, name="an080")
    thread.start()
    thread.join()
    (line,) = lines()
    _clean([line])
    assert (line["event"], line["error"]) == ("uncaught error", "ValueError")


class _ConfigDownError(RuntimeError):
    pass


def test_a_registered_class_maps_to_its_reason_code(lines: Lines) -> None:
    register_reasons({_ConfigDownError: StartupReason.CONFIG_UNAVAILABLE})
    error = _raised(_ConfigDownError(MARKER))
    assert reason_code(error) == "config_unavailable"
    logging.getLogger("vibesoar.an080").error("start refused", exc_info=error)
    (line,) = lines()
    _clean([line])
    assert line["reason"] == "config_unavailable"


class _TextReasonError(RuntimeError):
    """A ``reason`` that is free text (it may hold a value), not a code of an enum."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def test_a_reason_attribute_that_is_not_an_enum_is_ignored() -> None:
    assert reason_code(_TextReasonError("an080_looks_like_a_code")) is None
    assert reason_code(_TextReasonError(MARKER)) is None


def test_a_database_error_names_its_sqlstate() -> None:
    try:
        try:
            raise psycopg.errors.UniqueViolation(MARKER)
        except psycopg.Error as driver:
            raise RuntimeError(MARKER) from driver
    except RuntimeError as error:
        fields = error_fields(error)
        state = sqlstate(error)
    assert state == "23505"
    assert fields["sqlstate"] == "23505"
    assert MARKER not in json.dumps(fields)


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ("28P01", StartupReason.DATABASE_AUTHENTICATION_FAILED),
        ("3D000", StartupReason.DATABASE_MISSING),
        ("08006", StartupReason.DATABASE_UNREACHABLE),
        ("57P03", StartupReason.DATABASE_UNREACHABLE),
    ],
)
def test_a_startup_sqlstate_maps_to_its_reason_code(state: str, reason: StartupReason) -> None:
    error = psycopg.errors.lookup(state)(MARKER)
    assert reason_code(error) == reason.value


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _connect_error(url: str) -> psycopg.OperationalError:
    libpq = make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)
    try:
        psycopg.connect(libpq, connect_timeout=3).close()
    except psycopg.OperationalError as error:
        return error
    pytest.fail("the connection succeeded")


def test_a_refused_connection_logs_its_reason_and_no_host_user_or_database(
    lines: Lines,
) -> None:
    user, database = f"user_{MARKER}", f"db_{MARKER}"
    url = f"postgresql://{user}:{MARKER}@127.0.0.1:{_free_port()}/{database}"
    error = _connect_error(url)
    assert reason_code(error) == StartupReason.DATABASE_UNREACHABLE.value
    logging.getLogger("psycopg.pool").warning("error connecting in %r: %s", "pool-1", error)
    structlog.get_logger("vibesoar.an080").warning("database not reachable", **error_fields(error))
    found = lines()
    _clean(found)
    for line in found:
        assert "127.0.0.1" not in json.dumps(line)
        assert line["reason"] == "database_unreachable"


def _reachable_server() -> str:
    server = _server_url()
    try:
        psycopg.connect(
            make_url(server).set(drivername="postgresql").render_as_string(hide_password=False),
            connect_timeout=3,
        ).close()
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    return server


def test_a_wrong_password_is_authentication_failed() -> None:
    server = make_url(_reachable_server())
    error = _connect_error(server.set(password=MARKER).render_as_string(hide_password=False))
    assert reason_code(error) == StartupReason.DATABASE_AUTHENTICATION_FAILED.value
    assert MARKER not in json.dumps(error_fields(error))


def test_a_missing_database_is_database_missing() -> None:
    server = make_url(_reachable_server())
    name = f"vibesoar_an080_missing_{secrets.token_hex(4)}"
    error = _connect_error(server.set(database=name).render_as_string(hide_password=False))
    assert reason_code(error) == StartupReason.DATABASE_MISSING.value
    assert name not in json.dumps(error_fields(error))


@pytest.mark.parametrize(
    ("url", "refusal"),
    [
        ("postgresql://vibesoar:{marker}/vibesoar", DatabaseUrlRefusal.HOST),
        ("postgresql://vibesoar:{marker}@/vibesoar", DatabaseUrlRefusal.HOST),
        ("mysql://vibesoar:{marker}@db.example/vibesoar", DatabaseUrlRefusal.SCHEME),
        ("{marker}", DatabaseUrlRefusal.SCHEME),
        ("postgresql://vibesoar:x@db.example:{marker}/vibesoar", DatabaseUrlRefusal.PORT),
        ("postgresql://vibesoar:{marker}@db.example:99999/vibesoar", DatabaseUrlRefusal.PORT),
        ("postgresql://vibesoar:{marker}@db.example:5432/", DatabaseUrlRefusal.DATABASE),
        ("postgresql://vibesoar:{marker}@db.example:5432", DatabaseUrlRefusal.DATABASE),
        ("postgresql://vibesoar:{marker}@[::1/vibesoar", DatabaseUrlRefusal.MALFORMED),
    ],
)
def test_a_malformed_database_url_names_the_part_never_the_value(
    url: str, refusal: DatabaseUrlRefusal
) -> None:
    """The marker goes in here, not in the parameters: every xdist worker collects one id."""
    with pytest.raises(DatabaseUrlError) as refused:
        check_database_url(url.format(marker=MARKER))
    assert refused.value.reason is refusal
    assert refused.value.__cause__ is None
    assert refused.value.__context__ is None
    assert MARKER not in str(refused.value)
    assert MARKER not in repr(refused.value)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://vibesoar@127.0.0.1:5432/vibesoar",
        "postgresql+psycopg://app:secret@db.example/knots",
        "postgres://app@db.example/knots",
        "postgresql://app:secret@[::1]:5432/knots",
        "postgresql://app@/knots?host=/run/postgresql",
    ],
)
def test_a_well_formed_database_url_passes(url: str) -> None:
    check_database_url(url)


def test_the_settings_refuse_a_malformed_url_unwrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", f"postgresql://vibesoar:{MARKER}/vibesoar")
    with pytest.raises(DatabaseUrlError) as refused:
        DbSettings()
    assert refused.value.reason is DatabaseUrlRefusal.HOST
    assert str(refused.value) == "VIBESOAR_DATABASE_URL refused: database_url_host"
    assert reason_code(refused.value) == "database_url_host"
