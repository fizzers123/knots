"""Process-wide wiring of the scan task: system-scoped sessions, the scanner, the breaker.

Built lazily on the first job: the database from ``VIBESOAR_DATABASE_URL`` (the worker's
login, ``app_rw``), the scanner from ``VIBESOAR_ATTACHMENT_*``
(:func:`vibesoar_attachments.load_settings`). Settings outside their bounds are logged by
variable name and treated as no scanner: documents then stay held, never served. Tests
call :func:`configure` instead.
"""

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_attachments import (
    AttachmentScanner,
    AttachmentSettingsError,
    build_scanner,
    load_settings,
)
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.attachments.scan import ScannerBreaker
from vibesoar_worker.settings import Settings

log = structlog.get_logger("vibesoar.attachments")

_sessions: async_sessionmaker[AsyncSession] | None = None
_scanner: AttachmentScanner | None = None
_scanner_loaded = False
_breaker = ScannerBreaker()


def configure(
    *,
    sessions: async_sessionmaker[AsyncSession] | None = None,
    scanner: AttachmentScanner | None = None,
    breaker: ScannerBreaker | None = None,
) -> None:
    """Install sessions, a scanner and a breaker (tests), or reset everything to lazy
    construction with ``configure()``. A scanner of ``None`` with sessions given means "no
    scanner configured"."""
    global _sessions, _scanner, _scanner_loaded, _breaker
    _sessions = sessions
    _scanner = scanner
    _scanner_loaded = sessions is not None or scanner is not None
    _breaker = breaker if breaker is not None else ScannerBreaker()


def get_sessions() -> async_sessionmaker[AsyncSession]:
    global _sessions
    if _sessions is None:
        _sessions = system_sessions(async_engine(Settings().database_url.get_secret_value()))
    return _sessions


def get_scanner() -> AttachmentScanner | None:
    global _scanner, _scanner_loaded
    if not _scanner_loaded:
        try:
            _scanner = build_scanner(load_settings())
        except AttachmentSettingsError as error:
            log.error("attachment.scanner_settings_invalid", variables=error.variables)
            _scanner = None
        _scanner_loaded = True
    return _scanner


def get_breaker() -> ScannerBreaker:
    return _breaker
