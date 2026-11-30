"""Value-free logs for every KNOTS process (AN-080; NFR-07, NFR-08, NFR-15).

One root handler renders every record, ours and the libraries', as one JSON line through
:class:`ValueFreeFormatter`, in AN-069's line shape: the level, the logger, the event,
and for an error its class, the class chain, the ``module:line`` of every frame, the
SQLSTATE and a reason code. A line never carries a message's arguments, an exception's
text, a traceback, a stack or locals.

What each logger still shows (see ``README.md``, "What still reaches the log"):

- our own loggers (``vibesoar*``, structlog and stdlib): their event and fields, which
  our code chooses (ids, counts, codes, class names); an exception only by class;
- the libraries' loggers listed in :data:`SHOWN`: a fixed message template, never its
  arguments; ``procrastinate``: the action, the job id and the task name;
- every other logger (``asyncio``, ``py.warnings``, ...): ``withheld`` in place of the
  message, with the level, the logger, the place of the call and the class chain.

The module lives in ``vibesoar_db`` because the API and the worker both depend on it
already: both import it without a cycle and without a new package.
"""

import asyncio
import json
import logging
import re
import socket
import sys
import threading
import traceback
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from enum import Enum, StrEnum
from types import TracebackType
from typing import Final, TextIO
from uuid import UUID

import psycopg
import structlog
from structlog.typing import EventDict, WrappedLogger

__all__ = [
    "MAX_CHAIN",
    "MAX_FRAMES",
    "PROCESS_LOGGER",
    "QUIET_LEVELS",
    "SHOWN",
    "WITHHELD",
    "Shown",
    "StartupReason",
    "ValueFreeFormatter",
    "class_chain",
    "class_name",
    "configure_process_logging",
    "error_fields",
    "frame_places",
    "install_loop_handler",
    "loop_exception_handler",
    "reason_code",
    "register_reasons",
    "sqlstate",
]

type JsonValue = str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None

MAX_CHAIN: Final = 8
"""Exceptions named per error: the error, its causes and contexts, a group's members."""
MAX_FRAMES: Final = 40
"""Frames per exception, the innermost kept."""
WITHHELD: Final = "withheld"
"""The event of a library record whose message is not a known template."""
UNFORMATTABLE: Final = "unformattable"
PROCESS_LOGGER: Final = "vibesoar.process"
"""Uncaught errors and the event loop's errors."""
UNCAUGHT: Final = "uncaught error"
INTERRUPTED: Final = "interrupted"
BACKGROUND_FAILED: Final = "background task failed"

_SQLSTATE: Final = re.compile(r"[0-9A-Z]{5}")
_CODE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TASK: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_.:-]{0,127}")
_OWN_PREFIXES: Final = ("vibesoar.", "vibesoar_")


class StartupReason(StrEnum):
    """Why a process could not reach what it needs, by code (the DSN's own codes are
    :class:`vibesoar_db.settings.DatabaseUrlRefusal`)."""

    DATABASE_UNREACHABLE = "database_unreachable"
    DATABASE_AUTHENTICATION_FAILED = "database_authentication_failed"
    DATABASE_MISSING = "database_missing"
    DATABASE_CONNECTION_FAILED = "database_connection_failed"
    DATABASE_TIMEOUT = "database_timeout"
    DATABASE_ROLE_MISSING = "database_role_missing"
    CONFIG_UNAVAILABLE = "config_unavailable"


@dataclass(frozen=True)
class Shown:
    """The message templates of a library logger that may be shown, without arguments."""

    templates: frozenset[str]


SHOWN: Final[Mapping[str, Shown]] = {
    "uvicorn.error": Shown(
        frozenset(
            {
                "Started server process [%d]",
                "Finished server process [%d]",
                "Waiting for application startup.",
                "Application startup complete.",
                "Application startup failed. Exiting.",
                "Waiting for application shutdown.",
                "Application shutdown complete.",
                "Application shutdown failed. Exiting.",
                "Shutting down",
                "Uvicorn running on %s://%s:%d (Press CTRL+C to quit)",
                "Exception in 'lifespan' protocol\n",
                "ASGI 'lifespan' protocol appears unsupported.",
                "Exception in ASGI application\n",
                "Waiting for background tasks to complete. (CTRL+C to force quit)",
                "Waiting for connections to close. (CTRL+C to force quit)",
                "Cancel %s running task(s), timeout graceful shutdown exceeded",
            }
        )
    ),
    "sqlalchemy.pool": Shown(
        frozenset(
            {
                "Exception during reset or similar",
                "Exception closing connection %r",
                "Exception terminating connection %r",
                "Exception closing connection %r stranded by a failed connect event",
            }
        )
    ),
    "psycopg.pool": Shown(
        frozenset(
            {
                "error connecting in %r: %s",
                "reconnection attempt in pool %r failed after %s sec",
                "discarding broken connection: %s",
                "discarding closed connection: %s",
                "rolling back returned connection: %s",
                "rollback failed: %s: %s. Discarding connection %s",
                "closing returned connection: %s",
                "error resetting connection: %s",
                "task run %s failed: %s: %s",
            }
        )
    ),
}

QUIET_LEVELS: Final[Mapping[str, int]] = {
    "sqlalchemy": logging.WARNING,
    "psycopg": logging.WARNING,
    "httpx": logging.WARNING,
    "httpcore": logging.WARNING,
    "asyncio": logging.WARNING,
}
"""Loggers that log values or noise below WARNING; their warnings and errors still reach
the log. At INFO the SQLAlchemy engine logs every statement, psycopg's pool every checkout
and httpx every request's URL (a query string may hold a value); the pools' connection
errors stay (WARNING and up)."""


def _linked(exc: BaseException) -> list[BaseException]:
    linked: list[BaseException] = []
    if exc.__cause__ is not None:
        linked.append(exc.__cause__)
    elif exc.__context__ is not None and not exc.__suppress_context__:
        linked.append(exc.__context__)
    if isinstance(exc, BaseExceptionGroup):
        linked.extend(exc.exceptions)
    return linked


def class_chain(exc: BaseException) -> list[BaseException]:
    """The error, then its causes, contexts and group members, at most :data:`MAX_CHAIN`."""
    chain: list[BaseException] = []
    pending: deque[BaseException] = deque([exc])
    while pending and len(chain) < MAX_CHAIN:
        current = pending.popleft()
        if any(current is known for known in chain):
            continue
        chain.append(current)
        pending.extend(_linked(current))
    return chain


def class_name(exc: BaseException) -> str:
    """``module.QualifiedName`` of the exception's class."""
    cls = type(exc)
    return f"{cls.__module__}.{cls.__qualname__}"


def frame_places(exc: BaseException) -> list[str]:
    """``module:line`` of each frame of ``exc``'s traceback, innermost last."""
    places: list[str] = []
    for frame, line in traceback.walk_tb(exc.__traceback__):
        module: object = frame.f_globals.get("__name__")
        places.append(f"{module if isinstance(module, str) else '?'}:{line}")
    return places[-MAX_FRAMES:]


_reasons: dict[type[BaseException], str] = {}

_AUTHENTICATION_STATES: Final = frozenset({"28000", "28P01"})
_MISSING_STATES: Final = frozenset({"3D000"})
_SERVER_GONE_STATES: Final = frozenset({"57P01", "57P02", "57P03"})
_AUTHENTICATION_TEXT: Final = re.compile(
    r"password authentication failed|authentication failed|no password supplied"
    r'|role ".*" does not exist|no pg_hba\.conf entry'
)
_MISSING_TEXT: Final = re.compile(r'database ".*" does not exist')
_UNREACHABLE_TEXT: Final = re.compile(
    r"connection refused|could not connect|timeout expired|could not translate host name"
    r"|failed to resolve host|name or service not known|no route to host"
    r"|network is unreachable|connection timed out|server closed the connection unexpectedly"
    r"|the database system is (starting up|shutting down)"
)


def register_reasons(reasons: Mapping[type[BaseException], str]) -> None:
    """Classes of this process mapped to a reason code (``ConfigUnavailableError`` to
    ``config_unavailable``, ...). Replaces what was registered before."""
    _reasons.clear()
    _reasons.update(reasons)


def _state_of(link: BaseException) -> str | None:
    for candidate in (link, getattr(link, "orig", None)):
        state = getattr(candidate, "sqlstate", None)
        if isinstance(state, str) and _SQLSTATE.fullmatch(state):
            return state
    return None


def sqlstate(exc: BaseException) -> str | None:
    """The SQLSTATE of the first database error of the chain: a five-character code."""
    for link in class_chain(exc):
        state = _state_of(link)
        if state is not None:
            return state
    return None


def _own_code(link: BaseException) -> str | None:
    """A ``reason`` or ``code`` attribute that is a member of an enum with a code value."""
    for attribute in ("reason", "code"):
        value: object = getattr(link, attribute, None)
        code: object = value.value if isinstance(value, Enum) else None
        if isinstance(code, str) and _CODE.fullmatch(code):
            return code
    return None


def _database_reason(link: BaseException) -> str | None:
    state = _state_of(link)
    if state in _AUTHENTICATION_STATES:
        return StartupReason.DATABASE_AUTHENTICATION_FAILED.value
    if state in _MISSING_STATES:
        return StartupReason.DATABASE_MISSING.value
    if state is not None and (state.startswith("08") or state in _SERVER_GONE_STATES):
        return StartupReason.DATABASE_UNREACHABLE.value
    if isinstance(link, ConnectionError | socket.gaierror):
        return StartupReason.DATABASE_UNREACHABLE.value
    if isinstance(link, psycopg.OperationalError) and state is None:
        return _connection_failure_reason(link)
    return None


def _connection_failure_reason(error: psycopg.OperationalError) -> str:
    """A connection attempt fails without a SQLSTATE: libpq gives only its text. The text
    is read here, in the process, to pick a code; it is never logged."""
    text = str(error).lower()
    if _AUTHENTICATION_TEXT.search(text):
        return StartupReason.DATABASE_AUTHENTICATION_FAILED.value
    if _MISSING_TEXT.search(text):
        return StartupReason.DATABASE_MISSING.value
    if _UNREACHABLE_TEXT.search(text):
        return StartupReason.DATABASE_UNREACHABLE.value
    return StartupReason.DATABASE_CONNECTION_FAILED.value


def reason_code(exc: BaseException) -> str | None:
    """The reason code of an error: a registered class, an enum ``reason`` or ``code`` of
    the error or of its chain, else what the database answered (SQLSTATE or connection
    failure). ``None`` when nothing gives a code; never free text."""
    chain = class_chain(exc)
    for link in chain:
        for cls, code in _reasons.items():
            if isinstance(link, cls):
                return code
        own = _own_code(link)
        if own is not None:
            return own
    for link in chain:
        found = _database_reason(link)
        if found is not None:
            return found
    return None


def error_fields(exc: BaseException) -> dict[str, JsonValue]:
    """AN-069's fields of an error: ``error``, ``chain``, ``frames``, and ``sqlstate`` and
    ``reason`` when there is one."""
    chain = class_chain(exc)
    names: list[JsonValue] = [class_name(link) for link in chain]
    frames: list[JsonValue] = []
    for link in chain:
        places: list[JsonValue] = [*frame_places(link)]
        frames.append(places)
    fields: dict[str, JsonValue] = {
        "error": type(exc).__name__,
        "chain": names,
        "frames": frames,
    }
    state = sqlstate(exc)
    if state is not None:
        fields["sqlstate"] = state
    reason = reason_code(exc)
    if reason is not None:
        fields["reason"] = reason
    return fields


_STANDARD_ATTRIBUTES: Final = frozenset(
    vars(logging.LogRecord("", logging.INFO, "", 0, "", (), None))
) | {"message", "asctime"}
_STRUCTLOG_DROPPED: Final = frozenset({"exc_info", "exception", "stack_info", "stack"})


def _own(name: str) -> bool:
    return name == "vibesoar" or name.startswith(_OWN_PREFIXES)


def _under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(f"{prefix}.")


def _jsonable(value: object) -> JsonValue:
    """A field value of our own code. An exception is named by its class; an object of an
    unknown type by its type, never its ``str`` (which may hold a value)."""
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, BaseException):
        return type(value).__name__
    if isinstance(value, Enum):
        return _jsonable(value.value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, UUID | Decimal):
        return str(value)
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(item) for item in value]
    return f"<{type(value).__name__}>"


def _exception_of(value: object) -> BaseException | None:
    if isinstance(value, BaseException):
        return value
    if isinstance(value, tuple) and len(value) == 3 and isinstance(value[1], BaseException):
        return value[1]
    return None


def _record_error(record: logging.LogRecord) -> BaseException | None:
    """The record's exception: ``exc_info``, else a message or an argument that is one."""
    if record.exc_info is not None:
        found = _exception_of(record.exc_info)
        if found is not None:
            return found
    if isinstance(record.msg, BaseException):
        return record.msg
    args = record.args
    values: tuple[object, ...] = ()
    if isinstance(args, tuple):
        values = args
    elif isinstance(args, Mapping):
        values = tuple(args.values())
    for value in values:
        if isinstance(value, BaseException):
            return value
    return None


def _structlog_fields(event: Mapping[object, object]) -> tuple[dict[str, JsonValue], object]:
    fields: dict[str, JsonValue] = {}
    for key, value in event.items():
        name = str(key)
        if name in _STRUCTLOG_DROPPED or name.startswith("_"):
            continue
        fields[name] = _jsonable(value)
    return fields, event.get("exc_info")


def _extras(record: logging.LogRecord) -> dict[str, JsonValue]:
    return {
        key: _jsonable(value)
        for key, value in vars(record).items()
        if key not in _STANDARD_ATTRIBUTES and not key.startswith("_")
    }


def _procrastinate_fields(record: logging.LogRecord) -> dict[str, JsonValue]:
    """The action, the job id and the task name: never the call string (the arguments),
    the result, the job's lock or the worker's queues."""
    action: object = getattr(record, "action", None)
    fields: dict[str, JsonValue] = {
        "event": action if isinstance(action, str) and _CODE.fullmatch(action) else WITHHELD
    }
    job: object = getattr(record, "job", None)
    if isinstance(job, Mapping):
        job_id: object = job.get("id")
        if isinstance(job_id, int) and not isinstance(job_id, bool):
            fields["job_id"] = job_id
        task: object = job.get("task_name")
        if isinstance(task, str) and _TASK.fullmatch(task):
            fields["task"] = task
    return fields


def _shown_template(record: logging.LogRecord) -> str:
    if not isinstance(record.msg, str):
        return WITHHELD
    for prefix, shown in SHOWN.items():
        if _under(record.name, prefix):
            return record.msg if record.msg in shown.templates else WITHHELD
    return WITHHELD


class ValueFreeFormatter(logging.Formatter):
    """Every record as one JSON object on one line, without a value (see the module)."""

    def format(self, record: logging.LogRecord) -> str:
        """A record that cannot be formatted becomes the base line with ``UNFORMATTABLE``,
        never logging's own error report: that prints the message and its arguments."""
        try:
            line = self._line(record)
        except Exception:
            line = self._base(record)
            line["event"] = UNFORMATTABLE
        return json.dumps(line, separators=(",", ":"), ensure_ascii=False)

    @staticmethod
    def _base(record: logging.LogRecord) -> dict[str, JsonValue]:
        return {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
        }

    def _line(self, record: logging.LogRecord) -> dict[str, JsonValue]:
        line = self._base(record)
        fields: dict[str, JsonValue]
        error: BaseException | None
        if isinstance(record.msg, dict):
            fields, attached = _structlog_fields(record.msg)
            error = _exception_of(attached)
        else:
            if _own(record.name):
                fields = {"event": record.getMessage(), **_extras(record)}
            elif _under(record.name, "procrastinate"):
                fields = _procrastinate_fields(record)
            else:
                fields = {"event": _shown_template(record)}
            fields["at"] = f"{record.module}:{record.lineno}"
            error = _record_error(record)
        for key, value in fields.items():
            line.setdefault(key, value)
        if error is not None:
            for key, value in error_fields(error).items():
                line.setdefault(key, value)
        return line


_process = logging.getLogger(PROCESS_LOGGER)


def _resolve_exc_info(_: WrappedLogger, __: str, event_dict: EventDict) -> EventDict:
    """``exc_info=True`` (``log.exception``) becomes the exception itself, which the
    formatter renders by class; structlog never formats the traceback."""
    value: object = event_dict.get("exc_info")
    if value is True:
        event_dict["exc_info"] = sys.exc_info()[1]
    elif value is False or value is None:
        event_dict.pop("exc_info", None)
    else:
        event_dict["exc_info"] = _exception_of(value)
    return event_dict


def _excepthook(
    kind: type[BaseException], value: BaseException, trace: TracebackType | None
) -> None:
    if issubclass(kind, KeyboardInterrupt):
        _process.info(INTERRUPTED)
        return
    _process.critical(UNCAUGHT, exc_info=(kind, value, trace))


def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    if args.exc_value is None or isinstance(args.exc_value, SystemExit):
        return
    _process.critical(UNCAUGHT, exc_info=args.exc_value)


def loop_exception_handler(_: asyncio.AbstractEventLoop, context: dict[str, object]) -> None:
    """The event loop's errors (a task nobody awaited, a failing callback) by class only:
    asyncio's own line prints the task's repr, the callback's arguments and the text."""
    if "task" in context or "future" in context:
        kind = "task"
    elif "handle" in context:
        kind = "callback"
    elif "asyncgen" in context:
        kind = "asyncgen"
    else:
        kind = "loop"
    error = context.get("exception")
    _process.error(
        BACKGROUND_FAILED,
        exc_info=error if isinstance(error, BaseException) else None,
        extra={"kind": kind},
    )


def install_loop_handler(loop: asyncio.AbstractEventLoop) -> None:
    loop.set_exception_handler(loop_exception_handler)


def configure_process_logging(*, level: int = logging.INFO, stream: TextIO | None = None) -> None:
    """The one log setup of a KNOTS process: call it first, before anything logs.

    One root handler (stdout, or ``stream``) with :class:`ValueFreeFormatter`; structlog
    routed through it; Python warnings captured; uncaught errors of the process and of
    threads logged by class; logging's own error report off. The event loop's handler is
    installed in the loop (:func:`install_loop_handler`)."""
    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.setFormatter(ValueFreeFormatter())
    root = logging.getLogger()
    for previous in root.handlers[:]:
        root.removeHandler(previous)
    root.addHandler(handler)
    root.setLevel(level)
    for name, quiet in QUIET_LEVELS.items():
        logging.getLogger(name).setLevel(max(quiet, level))
    logging.captureWarnings(True)
    logging.raiseExceptions = False
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            _resolve_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )
    sys.excepthook = _excepthook
    threading.excepthook = _thread_excepthook
