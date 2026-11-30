"""Database configuration, read from ``VIBESOAR_*`` environment variables or ``.env``.

The database URL is checked when the settings load (AN-080): a malformed URL is refused
with :class:`DatabaseUrlError`, which names the part that is wrong (scheme, host, port,
database), never the value. Without the check, a URL without its host part
(``postgresql://user:<password>/db``) makes SQLAlchemy read the password as the port, and
its error (``invalid literal for int()``) prints the password.
"""

from enum import StrEnum
from typing import Annotated
from urllib.parse import SplitResult, parse_qs, urlsplit

from pydantic import AfterValidator, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

DATABASE_URL_ENV = "VIBESOAR_DATABASE_URL"
SCHEMES = frozenset({"postgresql", "postgresql+psycopg", "postgres"})


class DatabaseUrlRefusal(StrEnum):
    """The part of a database URL that is wrong; the value is the reason code."""

    MALFORMED = "database_url_malformed"
    SCHEME = "database_url_scheme"
    HOST = "database_url_host"
    PORT = "database_url_port"
    DATABASE = "database_url_database"


class DatabaseUrlError(Exception):
    """A malformed database URL refuses the start. Names the setting and the part only.

    Not a ``ValueError`` on purpose: raised from a settings validator, it passes through
    pydantic unchanged, so the error never echoes the input (as ``ConnectorCaFileError``).
    It is raised outside any ``except`` block, so it has no context that holds a value."""

    def __init__(self, reason: DatabaseUrlRefusal, setting: str = DATABASE_URL_ENV) -> None:
        self.reason = reason
        super().__init__(f"{setting} refused: {reason.value}")


def _split(url: str) -> SplitResult | None:
    """The URL's parts, or ``None`` when it does not split (an unbalanced IPv6 bracket)."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _port_is_valid(parts: SplitResult) -> bool:
    try:
        parts.port  # noqa: B018 reading it checks it, a number from 0 to 65535
    except ValueError:
        return False
    return True


def _password_stands_as_port(parts: SplitResult) -> bool:
    """``user:password`` stands where the host belongs: the "port" is the password."""
    return "@" not in parts.netloc and ":" in parts.netloc and not _port_is_valid(parts)


def _refusal(url: str) -> DatabaseUrlRefusal | None:
    parts = _split(url)
    if parts is None:
        return DatabaseUrlRefusal.MALFORMED
    if parts.scheme not in SCHEMES:
        return DatabaseUrlRefusal.SCHEME
    if _password_stands_as_port(parts):
        return DatabaseUrlRefusal.HOST
    if not _port_is_valid(parts):
        return DatabaseUrlRefusal.PORT
    if not parts.hostname and "host" not in parse_qs(parts.query):
        return DatabaseUrlRefusal.HOST
    database = parts.path.removeprefix("/")
    if not database or "/" in database:
        return DatabaseUrlRefusal.DATABASE
    return None


def check_database_url(url: str, setting: str = DATABASE_URL_ENV) -> None:
    """Raise :class:`DatabaseUrlError` when ``url`` is not a PostgreSQL URL with a host
    (or a ``host`` query parameter), a numeric port if any, and a database name."""
    refusal = _refusal(url)
    if refusal is not None:
        raise DatabaseUrlError(refusal, setting)


def _checked(value: SecretStr) -> SecretStr:
    check_database_url(value.get_secret_value())
    return value


DatabaseUrl = Annotated[SecretStr, AfterValidator(_checked)]
"""A database URL setting, checked when the settings load."""


class DbSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: DatabaseUrl = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")


def sqlalchemy_url(url: str) -> str:
    """Use the psycopg 3 driver for plain ``postgresql://`` URLs."""
    for prefix in ("postgresql+psycopg://", "postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url.removeprefix(prefix)
    msg = "database URL must start with postgresql://"
    raise ValueError(msg)
