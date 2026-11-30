"""Every answer of the connector routes, for every role, carries no secret, no secret
reference value, no instance URL, no rendered path and no product response content
(CN-020 acceptance criterion, CG1, CG16, NFR-08)."""

import re

import httpx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connectors_mock.remote.wire import PROFILES

from .conftest import PEOPLE, Caller, Repo
from .helpers import (
    BLOCK_AFTER,
    BLOCK_BEFORE,
    MDE,
    READ_AFTER,
    READ_BEFORE,
    XDR,
    approve_owner,
    to_prod,
    to_test,
)

FORBIDDEN = re.compile(r"/api-token|mock-world/(admin|scenario)-token|Bearer |https?://")
"""A reference value (``<id>/api-token``), a credential, or an instance URL."""
RENDERED = sorted(
    {f"{p.base}/{p.events.path}" for p in PROFILES} | {f"{p.base}/actions/" for p in PROFILES}
)
"""Rendered paths: a base path with a request path, as the broker would send them."""
_PARAM = re.compile(r"\{(\w+)\}")
CONNECTOR_READ_ROUTES = 12
"""Every read route of ADR 0018 section 8, and the lint (AN-071)."""
VALUES = {"connectorId": MDE, "version": "2", "actionId": "endpoint.isolate"}


def _clean(text: str) -> list[str]:
    found = [m.group(0) for m in FORBIDDEN.finditer(text)]
    return found + [path for path in RENDERED if path in text]


async def _world(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> list[httpx.Response]:
    """XDR v2 in PROD, MDE v2 in TEST with the owner's approval, MDE stopped."""
    answers: list[httpx.Response] = []
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    await to_prod(client, session, caller, repo, XDR)
    repo.edit(MDE, BLOCK_BEFORE, BLOCK_AFTER)
    number = await to_test(client, session, caller, repo, MDE)
    caller.use("sbrunner")
    answers.append(await approve_owner(client, MDE, number))
    caller.use("pfrei")
    answers.append(await client.post(f"/connectors/{MDE}/emergency-stop", json={"reason": "x"}))
    return answers


async def test_no_answer_carries_a_secret_a_reference_or_a_rendered_path(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
) -> None:
    answers = await _world(client, session, caller, repo)
    for answer in answers:
        assert answer.status_code == 200, answer.text
        assert _clean(answer.text) == [], answer.request.url
    paths = app.openapi()["paths"]
    assert isinstance(paths, dict)
    routes = sorted(p for p, ops in paths.items() if "/connectors/" in p and "get" in ops)
    assert len(routes) == CONNECTOR_READ_ROUTES
    answers_to_readers = 0
    for who in PEOPLE:
        caller.use(who)
        for template in routes:
            path = _PARAM.sub(lambda m: VALUES[m.group(1)], template).removeprefix("/api/v1")
            params = {"at": caller.now.isoformat()} if path.endswith("/as-of") else {}
            for target in (path, path.replace(MDE, XDR)):
                response = await client.get(target, params=params)
                assert response.status_code < 500, (who, target, response.text)
                assert _clean(response.text) == [], (who, target)
                answers_to_readers += response.status_code == 200
    assert answers_to_readers > 30
