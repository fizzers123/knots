from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from vibesoar_api.kernel.errors import ApiError, install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_contracts.enums import ErrorCode


class Body(BaseModel):
    secret_looking: int


def make_app() -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)

    @app.get("/conflict")
    async def conflict() -> None:
        raise ApiError(409, ErrorCode.INVALID_TRANSITION, "nope", {"allowedNextStates": ["a"]})

    @app.post("/body")
    async def body(_: Body) -> None:
        return None

    return app


def test_api_error_becomes_error_response() -> None:
    response = TestClient(make_app()).get("/conflict")
    assert response.status_code == 409
    assert response.json() == {
        "code": "invalid_transition",
        "message": "nope",
        "details": {"allowedNextStates": ["a"]},
    }


def test_validation_error_does_not_echo_input() -> None:
    response = TestClient(make_app()).post("/body", json={"secretLooking": "CH93-0000-0000"})
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"
    assert "CH93" not in response.text


def test_unknown_route_is_not_found() -> None:
    response = TestClient(make_app()).get("/missing")
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


def test_missing_principal_is_401() -> None:
    app = FastAPI()
    install_error_handlers(app)

    @app.get("/protected")
    async def protected(_: object = Depends(get_principal)) -> None:
        return None

    response = TestClient(app).get("/protected")
    assert response.status_code == 401
    assert response.json()["code"] == "unauthenticated"
