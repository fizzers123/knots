"""The running app implements exactly the contract routes under ``/api/v1``.

Browser redirects under ``/auth`` and the probes ``/healthz`` and ``/readyz`` are not
part of the REST contract.
"""

from vibesoar_api.main import create_app
from vibesoar_contracts.routes import API_PREFIX, ROUTES

PENDING_ROUTES: dict[str, str] = {}
"""Contract routes added by KN-002 (and LV-001) that the API does not serve yet, by owning issue.

The owning issue removes its entries when it implements the routes; the tests below fail
if a pending route is served or a served route is still listed here."""


def _app_operations() -> dict[tuple[str, str], str]:
    spec = create_app().openapi()
    paths = spec["paths"]
    assert isinstance(paths, dict)
    found: dict[tuple[str, str], str] = {}
    for path, operations in paths.items():
        if not path.startswith(API_PREFIX + "/"):
            continue
        for method, operation in operations.items():
            found[(method.upper(), path)] = operation["operationId"]
    return found


def test_every_app_route_is_in_the_contract() -> None:
    contract: dict[tuple[str, str], str] = {(r.method, r.full_path): r.operation_id for r in ROUTES}
    extra = {k: v for k, v in _app_operations().items() if contract.get(k) != v}
    assert extra == {}


def test_every_contract_route_is_served() -> None:
    served = _app_operations()
    missing = {
        r.operation_id for r in ROUTES if served.get((r.method, r.full_path)) != r.operation_id
    }
    assert missing == set(PENDING_ROUTES)


def test_pending_routes_are_contract_routes() -> None:
    assert set(PENDING_ROUTES) <= {r.operation_id for r in ROUTES}


def test_no_app_route_outside_the_api_prefix_except_probes() -> None:
    spec = create_app().openapi()
    paths = spec["paths"]
    assert isinstance(paths, dict)
    outside = {p for p in paths if not p.startswith(API_PREFIX + "/")}
    assert outside <= {"/healthz", "/readyz"}
