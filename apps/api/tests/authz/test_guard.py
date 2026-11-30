"""``authorize()`` turns denials into ``ErrorResponse`` answers."""

from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError, install_error_handlers
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import Classification, ErrorCode, Role
from vibesoar_policy import Action, Reason, Resource, ResourceKind

CID_TICKET = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-47702",
    ticket_id="SEC-INC-47702",
    classification=Classification.CID,
    assignment_group_id="soc-l2",
)

ADMIN = Principal(user_id="admin1", display_name="Admin", roles=frozenset({Role.PLATFORM_ADMIN}))
ANALYST = Principal(
    user_id="rkeller",
    display_name="R. Keller",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CID,
)


def test_allowed_returns_the_decision() -> None:
    assert authorize(ANALYST, Action.TICKET_READ, CID_TICKET).reason is Reason.ALLOWED


def test_denied_raises_403_with_reason() -> None:
    with pytest.raises(ApiError) as caught:
        authorize(ADMIN, Action.TICKET_READ, CID_TICKET, hide_existence=False)
    assert caught.value.status == 403
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert caught.value.details == {"reason": "no_rule"}


def test_reads_hide_existence_by_default() -> None:
    """LOW 9."""
    with pytest.raises(ApiError) as caught:
        authorize(ADMIN, Action.TICKET_READ, CID_TICKET)
    assert caught.value.status == 404
    assert caught.value.details == {}


def test_writes_answer_403_by_default() -> None:
    with pytest.raises(ApiError) as caught:
        authorize(ADMIN, Action.TICKET_UPDATE, CID_TICKET)
    assert caught.value.status == 403


def test_self_approval_is_never_hidden() -> None:
    own = Resource(
        kind=ResourceKind.TICKET,
        id="SVC-REQ-10001",
        state="waiting_for_approval",
        requester_id="rhuber",
    )
    approver = Principal(
        user_id="rhuber", display_name="R. Huber", roles=frozenset({Role.APPROVER})
    )
    with pytest.raises(ApiError) as caught:
        authorize(approver, Action.TICKET_DECIDE, own, hide_existence=True)
    assert caught.value.status == 403


def make_app(principal: Principal) -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)
    app.dependency_overrides[get_principal] = lambda: principal

    @app.get("/tickets/cid")
    async def read(caller: Annotated[Principal, Depends(get_principal)]) -> dict[str, str]:
        authorize(caller, Action.TICKET_READ, CID_TICKET)
        return {"id": CID_TICKET.id}

    return app


def test_platform_admin_gets_404_for_cid_ticket_over_http() -> None:
    response = TestClient(make_app(ADMIN)).get("/tickets/cid")
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"
    assert "SEC-INC-47702" not in response.text


def test_platform_admin_with_read_grant_still_gets_404_over_http() -> None:
    granted = Principal(
        user_id="admin1",
        display_name="Admin",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"ticket:SEC-INC-47702"}),
    )
    assert TestClient(make_app(granted)).get("/tickets/cid").status_code == 404


def test_platform_admin_with_reveal_grant_reads_cid_ticket_over_http() -> None:
    granted = Principal(
        user_id="admin1",
        display_name="Admin",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"reveal:ticket:SEC-INC-47702"}),
    )
    response = TestClient(make_app(granted)).get("/tickets/cid")
    assert response.status_code == 200


def test_analyst_reads_cid_ticket_over_http() -> None:
    assert TestClient(make_app(ANALYST)).get("/tickets/cid").status_code == 200
