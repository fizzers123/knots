"""Build ``openapi.json`` from :mod:`vibesoar_contracts.routes`."""

import inspect
import json
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Body, FastAPI, Path, Query, Response

import vibesoar_contracts
from vibesoar_contracts.common import ErrorResponse
from vibesoar_contracts.routes import PATH_PARAMS, ROUTES, Route

ERROR_DESCRIPTIONS = {
    400: "Bad request",
    401: "Not authenticated, MFA missing or step-up required",
    403: "Not allowed",
    404: "Not found or not visible to the caller",
    409: "Conflicts with the current state",
    422: "Validation failed",
    429: "Rate limited; retry after the time in the Retry-After header",
    503: "A connector needed for this call is unavailable",
}


def _stub(route: Route) -> Callable[[], Awaitable[None]]:
    """An endpoint that only carries the signature FastAPI needs to describe the route.

    FastAPI reads the parameters from ``__signature__``, which a function accepts at runtime
    but its static type does not declare."""

    async def endpoint() -> None:
        raise NotImplementedError(route.operation_id)

    params = [
        inspect.Parameter(
            name, inspect.Parameter.KEYWORD_ONLY, annotation=Annotated[PATH_PARAMS[name], Path()]
        )
        for name in route.path_params
    ]
    if route.query is not None:
        params.append(
            inspect.Parameter(
                "query", inspect.Parameter.KEYWORD_ONLY, annotation=Annotated[route.query, Query()]
            )
        )
    if route.body is not None:
        params.append(
            inspect.Parameter(
                "body", inspect.Parameter.KEYWORD_ONLY, annotation=Annotated[route.body, Body()]
            )
        )
    setattr(endpoint, "__signature__", inspect.Signature(params))  # noqa: B010 not in the type
    return endpoint


def build_app() -> FastAPI:
    app = FastAPI(
        title="KNOTS API",
        version=vibesoar_contracts.__version__,
        description="Contract of the KNOTS demo API. Generated from vibesoar_contracts.",
        separate_input_output_schemas=False,
    )
    for route in ROUTES:
        responses: dict[int | str, dict[str, object]] = {
            code: {"model": ErrorResponse, "description": ERROR_DESCRIPTIONS[code]}
            for code in route.all_errors
        }
        if route.media_types:
            responses[route.status_code] = {
                "description": "Successful Response",
                "content": {mt: {"schema": {"type": "string"}} for mt in route.media_types},
            }
            app.add_api_route(
                route.full_path,
                _stub(route),
                methods=[route.method],
                operation_id=route.operation_id,
                summary=route.summary,
                tags=[route.tag],
                response_class=Response,
                status_code=route.status_code,
                responses=responses,
            )
            continue
        app.add_api_route(
            route.full_path,
            _stub(route),
            methods=[route.method],
            operation_id=route.operation_id,
            summary=route.summary,
            tags=[route.tag],
            response_model=route.response,
            status_code=route.status_code,
            responses=responses,
        )
    return app


def _prune_unreferenced_schemas(spec: dict[str, object]) -> dict[str, object]:
    """Drop component schemas nothing points to (pydantic emits some, e.g. ``JsonValue``)."""
    components = spec.get("components")
    if not isinstance(components, dict):
        return spec
    schemas = components.get("schemas")
    if not isinstance(schemas, dict):
        return spec
    while True:
        text = json.dumps({k: v for k, v in spec.items() if k != "components"}) + json.dumps(
            schemas
        )
        unused = [name for name in schemas if f'"#/components/schemas/{name}"' not in text]
        if not unused:
            return spec
        for name in unused:
            del schemas[name]


def _not_null(schema: object) -> object:
    """``anyOf: [X, {type: null}]`` becomes ``X``; anything else is kept."""
    if not isinstance(schema, dict):
        return schema
    variants = schema.get("anyOf")
    if not isinstance(variants, list):
        return schema
    kept = [v for v in variants if v != {"type": "null"}]
    if len(kept) == len(variants):
        return schema
    rest = {k: v for k, v in schema.items() if k != "anyOf"}
    if len(kept) == 1 and isinstance(kept[0], dict):
        return {**kept[0], **rest}
    return {**rest, "anyOf": kept}


def _query_params_not_nullable(spec: dict[str, object]) -> dict[str, object]:
    """A query parameter is absent or has a value; it can never be JSON ``null``.

    Pydantic describes ``x: str | None = None`` as nullable, so generated clients would
    accept ``null`` and send the string ``"null"``. Optional query parameters are
    therefore described as not required and not nullable.
    """
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return spec
    for operations in paths.values():
        if not isinstance(operations, dict):
            continue
        for operation in operations.values():
            parameters = operation.get("parameters") if isinstance(operation, dict) else None
            if not isinstance(parameters, list):
                continue
            for parameter in parameters:
                if isinstance(parameter, dict) and parameter.get("in") == "query":
                    parameter["schema"] = _not_null(parameter.get("schema"))
    return spec


def build_openapi() -> dict[str, object]:
    return _prune_unreferenced_schemas(_query_params_not_nullable(build_app().openapi()))


def render_openapi() -> str:
    return json.dumps(build_openapi(), indent=2, ensure_ascii=False) + "\n"
