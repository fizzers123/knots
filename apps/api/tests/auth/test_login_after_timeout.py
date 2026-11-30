"""FT-094: one sign-in after a session timeout works (the re-login the user reported).

After an idle or absolute timeout the web app starts a new login on its own. Two ways made
the first sign-in end on ``bad_request`` ("The login request is invalid or has expired"),
reproduced here before the fix:

- **Two flows in one browser.** Two tabs (or two 401s at once) each started a login. The
  second flow replaced the login cookie, so the callback of the first, the one the person
  completed, no longer matched its browser binding.
- **A flow older than the login timeout.** The login started while nobody was at the
  screen; the IdP's page sat there past ``login_timeout`` (and the login cookie's max-age),
  and the IdP completed the old flow (Keycloak restarts an expired login of its own with
  the original ``state``).

The checks stay as they are: ``state`` single use, the browser binding, ``login_timeout``.
A browser now keeps one binding per flow it has out, and a refused callback in a browser
lands on the web app's page that offers one new sign-in, not on raw JSON.
"""

from urllib.parse import parse_qs, urlsplit

import httpx

from vibesoar_api.auth.runtime import MAX_LOGIN_BINDINGS, login_bindings
from vibesoar_api.auth.sessions import new_token

from .fakes import WEB, Harness

LOGIN = "__Host-vibesoar_login"
HTML = {"accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
EXPIRED_PAGE = f"{WEB}/signed-out?result=login-expired"


async def _callback(
    harness: Harness, url: str, code: str, headers: dict[str, str] | None = None
) -> httpx.Response:
    state = parse_qs(urlsplit(url).query)["state"][0]
    return await harness.client.get(
        "/api/v1/auth/callback", params={"code": code, "state": state}, headers=headers
    )


async def test_two_logins_in_one_browser_the_first_completes(harness: Harness) -> None:
    """The sign-in that completed ends every pending binding of the browser: the other
    tab's flow is refused and offers a new sign-in (which the IdP's session answers)."""
    first = await harness.start(returnTo="/queues/mine")
    second = await harness.start(returnTo="/tickets/SEC-INC-48213")

    response = await harness.callback(first, harness.idp.approve(first))

    assert response.status_code == 303, response.text
    assert response.headers["location"] == f"{WEB}/queues/mine"
    assert harness.session_cookie() is not None
    late = await _callback(harness, second, harness.idp.approve(second), HTML)
    assert late.status_code == 303
    assert late.headers["location"].startswith(EXPIRED_PAGE)


async def test_two_logins_in_one_browser_the_second_completes(harness: Harness) -> None:
    await harness.start()
    second = await harness.start(returnTo="/approvals")

    response = await harness.callback(second, harness.idp.approve(second))

    assert response.status_code == 303, response.text
    assert response.headers["location"] == f"{WEB}/approvals"


async def test_each_flow_has_its_own_fresh_binding(harness: Harness) -> None:
    await harness.start()
    one = login_bindings(harness.client.cookies.get(LOGIN) or "")
    await harness.start()
    two = login_bindings(harness.client.cookies.get(LOGIN) or "")

    assert len(one) == 1
    assert len(two) == 2
    assert two[0] == one[0]
    assert two[1] != one[0]


async def test_a_browser_keeps_at_most_five_bindings(harness: Harness) -> None:
    urls = [await harness.start() for _ in range(MAX_LOGIN_BINDINGS + 1)]

    assert len(login_bindings(harness.client.cookies.get(LOGIN) or "")) == MAX_LOGIN_BINDINGS
    oldest_without_its_binding = await harness.callback(urls[0], harness.idp.approve(urls[0]))
    assert oldest_without_its_binding.status_code == 400
    assert harness.session_cookie() is None
    newest = await harness.callback(urls[-1], harness.idp.approve(urls[-1]))
    assert newest.status_code == 303


async def test_a_planted_binding_never_completes_a_flow_of_this_browser(
    harness: Harness,
) -> None:
    """Login CSRF and fixation: a value set in the cookie before the login binds nothing of
    the new flow; each flow's binding is a fresh random token."""
    planted = new_token()
    await harness.start()
    domain = next(c.domain for c in harness.client.cookies.jar if c.name == LOGIN)
    harness.client.cookies.clear()
    harness.client.cookies.set(LOGIN, f"{planted}.not-a-token", domain=domain)
    url = await harness.start()

    bindings = login_bindings(harness.client.cookies.get(LOGIN) or "")
    assert bindings[0] == planted
    assert "not-a-token" not in (harness.client.cookies.get(LOGIN) or "")
    _leave_only(harness, planted, domain)
    response = await harness.callback(url, harness.idp.approve(url))
    assert response.status_code == 400
    assert harness.session_cookie() is None


def _leave_only(harness: Harness, planted: str, domain: str) -> None:
    """Only the planted value is left: the flow's own binding is gone."""
    harness.client.cookies.clear()
    harness.client.cookies.set(LOGIN, planted, domain=domain)


async def test_a_login_past_the_timeout_offers_a_new_sign_in(harness: Harness) -> None:
    """The IdP's page sat past ``login_timeout``: still refused, now with a page. The
    page's "Sign in again" starts one new flow, which completes."""
    url = await harness.start(returnTo="/tickets/SEC-INC-48213?tab=network")
    harness.clock.advance(minutes=11)

    response = await _callback(harness, url, harness.idp.approve(url), HTML)

    assert response.status_code == 303
    assert response.headers["location"] == (
        f"{EXPIRED_PAGE}&returnTo=%2Ftickets%2FSEC-INC-48213%3Ftab%3Dnetwork"
    )
    assert response.headers["cache-control"] == "no-store"
    assert harness.session_cookie() is None
    assert not harness.sink.events
    again = await harness.login(returnTo="/tickets/SEC-INC-48213?tab=network")
    assert again.status_code == 303
    assert again.headers["location"] == f"{WEB}/tickets/SEC-INC-48213?tab=network"


async def test_a_refused_callback_never_names_another_browsers_page(harness: Harness) -> None:
    url = await harness.start(returnTo="/tickets/SEC-INC-48213")
    harness.client.cookies.delete(LOGIN)

    response = await _callback(harness, url, harness.idp.approve(url), HTML)

    assert response.status_code == 303
    assert response.headers["location"] == EXPIRED_PAGE
    assert harness.session_cookie() is None


async def test_an_unknown_or_used_state_offers_a_new_sign_in(harness: Harness) -> None:
    url = await harness.start()
    first = await harness.callback(url, harness.idp.approve(url))
    assert first.status_code == 303
    harness.client.cookies.clear()

    replay = await _callback(harness, url, harness.idp.approve(url), HTML)
    forged = await harness.client.get(
        "/api/v1/auth/callback", params={"code": "x", "state": "forged"}, headers=HTML
    )
    missing = await harness.client.get("/api/v1/auth/callback", headers=HTML)

    for response in (replay, forged, missing):
        assert response.status_code == 303
        assert response.headers["location"] == EXPIRED_PAGE
    assert harness.session_cookie() is None


async def test_a_script_still_gets_the_json_error(harness: Harness) -> None:
    url = await harness.start()
    harness.clock.advance(minutes=11)

    response = await _callback(
        harness, url, harness.idp.approve(url), {"accept": "application/json"}
    )

    assert response.status_code == 400
    assert response.json()["code"] == "bad_request"
