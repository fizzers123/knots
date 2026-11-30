"""Register an endpoint for a contract route: path, method, operation id, summary, tag,
status code and response model all come from ``vibesoar_contracts.routes``."""

from collections.abc import Awaitable, Callable

from fastapi import APIRouter

from vibesoar_contracts.routes import API_PREFIX, ROUTES, Route

CONTRACT: dict[str, Route] = {r.operation_id: r for r in ROUTES}

type Endpoint[**P, T] = Callable[P, Awaitable[T]]


def contract_route[**P, T](
    router: APIRouter, operation_id: str
) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    """Decorator. ``router`` must have the prefix ``API_PREFIX`` (or none)."""
    route = CONTRACT[operation_id]
    path = route.full_path if router.prefix != API_PREFIX else route.path
    return router.api_route(
        path,
        methods=[route.method],
        operation_id=operation_id,
        summary=route.summary,
        tags=[route.tag],
        status_code=route.status_code,
        response_model=None if route.media_types else route.response,
    )
