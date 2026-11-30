"""The startup check of AN-066: every route's session is function-scoped.

A route reaches the request's session through ``kernel.db.get_session``, directly or
through other dependencies (``authz.get_authorized_session``). Declared with
``scope="function"`` it commits before the answer leaves. FastAPI keys its dependency
cache by scope too, so a ``Depends(get_session)`` without it gives the route a second
session that commits only after the answer was sent, and splits its transaction in two.

:func:`check` walks the dependency tree of every route of the app and raises
:class:`SessionScopeError` naming the operation id and the dependency path of each
``get_session`` that is not function-scoped. :func:`install` runs it when the app starts
(its lifespan), after every module's router and setup hook is in: the API refuses to
serve rather than answer before its commit.
"""

from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, iter_route_contexts
from starlette.routing import BaseRoute

from vibesoar_api.kernel.db import SESSION_SCOPE, get_session


class SessionScopeError(RuntimeError):
    """A route reaches ``get_session`` without ``scope="function"``."""

    def __init__(self, faults: Sequence[str]) -> None:
        super().__init__(
            "Every Depends(get_session) must be function-scoped, so the request commits "
            "before it answers (AN-066; kernel.db.SessionDep): " + "; ".join(faults)
        )
        self.faults = tuple(faults)


def _name(dependant: Dependant) -> str:
    call = dependant.call
    name = getattr(call, "__name__", None)
    return name if isinstance(name, str) else repr(call)


def _walk(dependant: Dependant, path: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
    """The dependency path of every ``get_session`` below ``dependant`` that is not
    function-scoped."""
    for sub in dependant.dependencies:
        here = (*path, _name(sub))
        if sub.call is get_session and sub.scope != SESSION_SCOPE:
            yield here
        yield from _walk(sub, here)


def _api_routes(routes: Sequence[BaseRoute]) -> Iterator[APIRoute]:
    for context in iter_route_contexts(routes):
        route = context.original_route
        if isinstance(route, APIRoute):
            yield route


def faults(app: FastAPI) -> list[str]:
    """``<operation id> <method> <path>: <dependency path>`` per request-scoped session."""
    found: list[str] = []
    for route in _api_routes(app.routes):
        name = route.operation_id or route.name
        methods = ",".join(sorted(route.methods or ()))
        for path in _walk(route.dependant, (_name(route.dependant),)):
            found.append(f"{name} {methods} {route.path}: {' > '.join(path)}")
    return found


def check(app: FastAPI) -> None:
    """Raises :class:`SessionScopeError` when any route reaches a request-scoped session."""
    found = faults(app)
    if found:
        raise SessionScopeError(found)


def install(app: FastAPI) -> None:
    """Run :func:`check` when the app starts, before it serves its first request."""
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        check(application)
        async with previous(application):
            yield

    app.router.lifespan_context = lifespan
