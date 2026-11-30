"""No token, code, verifier or cookie ever reaches a log line (acceptance criterion)."""

import logging
from urllib.parse import parse_qs, urlsplit

import pytest

from .fakes import Harness

STEP_UP = "/api/v1/auth/step-up"


def _remember(secrets: list[str], cookie_headers: list[str]) -> None:
    for header in cookie_headers:
        value = header.split(";", 1)[0].split("=", 1)[1].strip('"')
        if value:
            secrets.append(value)


async def _succeed_in_every_flow(harness: Harness, secrets: list[str]) -> None:
    """Successful login, API use, an eligibility refresh (refresh grant) with a role change
    in the IdP (LV-040), step-up, privileged call, logout."""
    url = await harness.start()
    secrets += parse_qs(urlsplit(url).query)["state"] + parse_qs(urlsplit(url).query)["nonce"]
    response = await harness.callback(url, harness.idp.approve(url))
    _remember(secrets, response.headers.get_list("set-cookie"))
    await harness.client.get("/api/v1/me")
    harness.idp.change_user("rkeller", roles=["analyst_l2", "analyst_l1"])
    harness.clock.advance(seconds=61)
    await harness.client.get("/api/v1/me")
    assert harness.idp.refreshes == ["refresh_token"]
    harness.clock.advance(seconds=30)
    step_up = await harness.login(path=STEP_UP)
    _remember(secrets, step_up.headers.get_list("set-cookie"))
    await harness.client.post("/probe/privileged")
    await harness.client.post("/api/v1/auth/logout")


async def _fail_in_every_way(harness: Harness) -> None:
    """MFA missing, bad token, rejected code, expired session."""
    await harness.login({"amr": ["pwd"]})
    await harness.login({"nonce": "other"})
    harness.idp.reject_code_with = "invalid_grant"
    await harness.login()
    harness.idp.reject_code_with = None
    await harness.login()
    harness.clock.advance(minutes=16)
    await harness.client.get("/probe/whoami")


def _server_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The test client plays the browser; its own httpx lines show the URLs the browser
    visits (the callback carries ``code`` by design). Only server-side lines count."""
    return [
        f"{r.name} {r.getMessage()} {r.args!r}"
        for r in caplog.records
        if not (r.name == "httpx" and "https://testserver/" in r.getMessage())
    ]


async def test_no_tokens_in_logs(
    harness: Harness, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    secrets: list[str] = []
    await _succeed_in_every_flow(harness, secrets)
    await _fail_in_every_way(harness)

    secrets += harness.idp.issued
    captured = capsys.readouterr()
    server_lines = _server_lines(caplog)
    server_httpx_lines_kept = any("idp.test" in line for line in server_lines)
    assert server_httpx_lines_kept
    logs = "\n".join([*server_lines, captured.out, captured.err, repr(harness.sink.events)])
    capture_saw_the_auth_log_lines = "auth.login_succeeded" in logs
    assert capture_saw_the_auth_log_lines
    assert "auth.login_rejected" in logs
    assert "auth.step_up_succeeded" in logs
    assert "auth.eligibility_changed" in logs
    assert len(secrets) > 20
    leaked = [line for line in logs.splitlines() if any(s in line for s in secrets)]
    assert leaked == []
    for marker in ("eyJ", "at-", "rt-", "code-", "Bearer"):
        assert marker not in logs
