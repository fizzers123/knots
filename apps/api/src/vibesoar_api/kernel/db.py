"""One async engine per process and a transaction per request, committed before the
request answers (AN-066)."""

from collections.abc import AsyncIterator
from typing import Annotated, Final, Literal

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import end_kept_scope

_engine: AsyncEngine | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        _engine = async_engine()
    return _engine


SESSION_SCOPE: Final[Literal["function"]] = "function"
"""The scope every ``Depends(get_session, ...)`` declares (AN-066): FastAPI then ends the
dependency after the route returned and its answer is serialized, and before the answer's
first byte is sent (``fastapi.routing.request_response``)."""


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: commits when the request succeeds, rolls back otherwise.

    Declared with ``scope="function"`` (:data:`SessionDep`, AN-066), the closing commit runs
    **before the answer leaves**: after the route returned and its answer was serialized,
    before the first byte is sent. A change is therefore committed, with its outbox event
    (its audit record and activity entry), when the client reads the answer, and a read on
    another connection right after it finds the change (AN-064's 404). A commit that fails
    there answers 500 with the generic error body (``security._unhandled``), never the
    success body, and the transaction with its outbox event is rolled back (NFR-06).

    Without the scope (the FastAPI default ``"request"`` for a generator), the commit would
    run after the answer was sent. The scope is part of FastAPI's dependency cache key, so
    a route mixing both would get two sessions and split its transaction; the startup
    check of :mod:`vibesoar_api.kernel.session_scope` refuses such an app.

    A route may still ``await session.commit()`` itself (VS-012 review M2, BD-011, BD-012,
    AN-064); the closing commit then has nothing left to do.

    A row security scope the request kept over its commits and rollbacks
    (``authz.apply_row_security(..., keep=True)``) ends here with the request, on success
    and on error (FT-080).
    """
    async with AsyncSession(get_engine(), expire_on_commit=False) as session:
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise
        finally:
            end_kept_scope(session)


SessionDep = Annotated[AsyncSession, Depends(get_session, scope=SESSION_SCOPE)]
"""The request's session, committed before the answer leaves (AN-066)."""
