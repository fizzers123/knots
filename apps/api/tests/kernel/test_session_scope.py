"""AN-066: every route's session is function-scoped, and the app refuses to start otherwise.

FastAPI keys its dependency cache by scope, so a ``Depends(get_session)`` without
``scope="function"`` gives its route a second session that commits after the answer was
sent. ``kernel.session_scope`` walks every route's dependency tree; its startup check (the
kernel's discovery hook, in the app's lifespan) refuses such an app and names the operation
id and the dependency path.
"""

from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.exceptions import DependencyScopeError
from fastapi.routing import APIRoute, iter_route_contexts
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz.rls import AuthorizedSessionDep, get_authorized_session
from vibesoar_api.kernel.db import SessionDep, get_session
from vibesoar_api.kernel.session_scope import SessionScopeError, check, faults, install
from vibesoar_api.main import create_app
from vibesoar_contracts.routes import ROUTES

CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _scopes(dependant: Dependant) -> list[str | None]:
    """The declared scope of every ``get_session`` below ``dependant``."""
    found: list[str | None] = []
    for sub in dependant.dependencies:
        if sub.call is get_session:
            found.append(sub.scope)
        found += _scopes(sub)
    return found


def _routes(app: FastAPI) -> dict[str, APIRoute]:
    routes: dict[str, APIRoute] = {}
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if isinstance(route, APIRoute) and route.operation_id:
            routes[route.operation_id] = route
    return routes


def test_every_changing_contract_route_reaches_one_function_scoped_session() -> None:
    app = create_app()
    assert faults(app) == []
    routes = _routes(app)
    changing = [r.operation_id for r in ROUTES if r.method in CHANGING]
    assert len(changing) >= 149
    unscoped = {
        operation_id: _scopes(routes[operation_id].dependant)
        for operation_id in changing
        if not _scopes(routes[operation_id].dependant)
        or set(_scopes(routes[operation_id].dependant)) != {"function"}
    }
    assert unscoped == {}, "every changing route's session is function-scoped"


def test_no_route_of_the_app_reaches_a_request_scoped_session() -> None:
    app = create_app()
    for route in _routes(app).values():
        assert set(_scopes(route.dependant)) <= {"function"}, route.operation_id


def _probe_app() -> FastAPI:
    app = FastAPI()

    def lookup(session: Annotated[AsyncSession, Depends(get_session)]) -> AsyncSession:
        return session

    @app.post("/scoped", operation_id="probeScoped")
    async def scoped(session: SessionDep, authorized: AuthorizedSessionDep) -> None:
        return None

    @app.post("/request-scoped", operation_id="probeRequestScoped")
    async def request_scoped(session: Annotated[AsyncSession, Depends(get_session)]) -> None:
        return None

    @app.post("/mixed", operation_id="probeMixed")
    async def mixed(
        session: AuthorizedSessionDep, found: Annotated[AsyncSession, Depends(lookup)]
    ) -> None:
        return None

    return app


def test_the_check_names_the_operation_and_the_dependency_path() -> None:
    app = _probe_app()
    assert faults(app) == [
        "probeRequestScoped POST /request-scoped: request_scoped > get_session",
        "probeMixed POST /mixed: mixed > lookup > get_session",
    ]
    with pytest.raises(SessionScopeError) as refused:
        check(app)
    assert refused.value.faults == tuple(faults(app))
    assert "probeRequestScoped POST /request-scoped: request_scoped > get_session" in str(
        refused.value
    )


async def test_the_app_refuses_to_start_with_a_request_scoped_session() -> None:
    app = _probe_app()
    started: list[str] = []
    previous = app.router.lifespan_context

    install(app)
    assert app.router.lifespan_context is not previous
    with pytest.raises(SessionScopeError, match="probeMixed POST /mixed"):
        async with app.router.lifespan_context(app):
            started.append("served")
    assert started == []


async def test_create_app_installs_the_startup_check() -> None:
    app = create_app()

    @app.post("/an066-probe", operation_id="an066Probe")
    async def probe(session: Annotated[AsyncSession, Depends(get_session)]) -> None:
        return None

    with pytest.raises(
        SessionScopeError, match="an066Probe POST /an066-probe: probe > get_session"
    ):
        async with app.router.lifespan_context(app):
            pytest.fail("the app started")


def test_a_request_scoped_authorized_session_is_refused_when_declared() -> None:
    """FastAPI's own rule: a request-scoped generator over the function-scoped session."""
    app = FastAPI()
    with pytest.raises(DependencyScopeError, match="cannot depend on dependencies with scope"):

        @app.post("/bad")
        async def bad(session: Annotated[AsyncSession, Depends(get_authorized_session)]) -> None:
            return None


def test_a_scoped_app_passes() -> None:
    app = FastAPI()

    @app.post("/good", operation_id="good")
    async def good(session: SessionDep, authorized: AuthorizedSessionDep) -> None:
        return None

    check(app)
    assert faults(app) == []
