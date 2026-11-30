"""GP-008, tests only: one sign-in through the homelab's front door from a given address.

Runs the browser's sign-in without a browser (standard library only, so it runs in the
backend image on any Docker network): the API's login, Keycloak's password and one-time
code forms, the callback, ``GET /api/v1/me``, then the sign-out. ``--connect`` sends every
request to another address than the names' (a reverse proxy in front, or Caddy itself)
while TLS (SNI) and the ``Host`` header keep the names, as a browser behind that DNS
answer would. ``--forwarded-for`` adds a forged ``X-Forwarded-For`` to every request,
``--published-seed`` first answers with the realm export's published seed and expects the
refusal. Prints check names and HTTP statuses only, never a secret, a cookie or a code.
Keycloak refuses a one-time code twice: sign the same user in at most once per 30 s.

    python -I signin_probe.py --public https://knots.example --auth https://auth.knots.example \\
      --user rkeller --users demo-users.txt --seeds demo-totp.txt --cacert proxy.crt \\
      [--connect 10.213.89.3:443] [--forwarded-for 198.51.100.7] [--published-seed]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import http.client
import re
import socket
import ssl
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

FORM = re.compile(r'<form[^>]*\bid="(?P<id>[^"]+)"[^>]*\baction="(?P<action>[^"]+)"', re.S)
FORM_ALT = re.compile(r'<form[^>]*\baction="(?P<action>[^"]+)"[^>]*\bid="(?P<id>[^"]+)"', re.S)
QUICK_LOGIN_PAUSE_SECONDS = 1.5
"""Keycloak's quick-login check locks the user out after two failures within a second."""


class ProbeError(RuntimeError):
    """A step that did not answer as the sign-in needs; names the step and a status only."""


@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: str

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")


@dataclass
class Client:
    connect: tuple[str, int] | None
    context: ssl.SSLContext
    forwarded_for: str
    cookies: dict[str, dict[str, str]] = field(default_factory=dict)

    def request(
        self, method: str, url: str, body: str | None = None, headers: dict[str, str] | None = None
    ) -> Response:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port or 443
        target = self.connect or (host, port)
        conn = _Connection(host, port, target, self.context)
        sent = dict(headers or {})
        jar = self.cookies.get(host, {})
        if jar:
            sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if self.forwarded_for:
            sent["X-Forwarded-For"] = self.forwarded_for
        if body is not None:
            sent.setdefault("Content-Type", "application/x-www-form-urlencoded")
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        try:
            conn.request(method, path or "/", body=body, headers=sent)
            raw = conn.getresponse()
            response = Response(raw.status, raw.getheaders(), raw.read().decode("utf-8", "replace"))
        finally:
            conn.close()
        for name, value in response.headers:
            if name.lower() == "set-cookie":
                key, _, rest = value.partition("=")
                cookie_value = rest.split(";", 1)[0]
                expired = "max-age=0" in value.lower() or not cookie_value
                if expired:
                    self.cookies.setdefault(host, {}).pop(key.strip(), None)
                else:
                    self.cookies.setdefault(host, {})[key.strip()] = cookie_value
        return response


class _Connection(http.client.HTTPSConnection):
    """TLS to ``target`` with the URL's host name as SNI (and ``Host``)."""

    def __init__(
        self, host: str, port: int, target: tuple[str, int], context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port, context=context, timeout=30)
        self._target = target
        self._tls = context

    def connect(self) -> None:
        sock = socket.create_connection(self._target, timeout=30)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


def form_action(page: str, form_id: str) -> str | None:
    for pattern in (FORM, FORM_ALT):
        for match in pattern.finditer(page):
            if match.group("id") == form_id:
                return html.unescape(match.group("action"))
    return None


def secret_of(path: Path, user: str) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == user:
            return parts[1]
    raise ProbeError(f"{path.name} has nothing for {user}")


def totp(key: bytes, at: float) -> str:
    mac = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def fresh_totp(key: bytes) -> str:
    left = 30 - time.time() % 30
    if left < 4:
        time.sleep(left + 0.3)
    return totp(key, time.time())


def follow(client: Client, response: Response, url: str, until: str) -> tuple[Response, str]:
    """Follows redirects until the URL starts with ``until`` or a page answers."""
    for _ in range(10):
        location = response.header("location")
        if response.status not in (301, 302, 303, 307, 308) or not location:
            return response, url
        url = urljoin(url, location)
        if url.startswith(until):
            return response, url
        response = client.request("GET", url)
    raise ProbeError("too many redirects")


def check(name: str, ok: bool, detail: str = "") -> bool:
    sys.stdout.write(f"{'ok  ' if ok else 'FAIL'} {name}{f' ({detail})' if detail else ''}\n")
    return ok


def probe(args: argparse.Namespace) -> bool:
    context = ssl.create_default_context()
    for ca in args.cacert:
        context.load_verify_locations(cafile=ca)
    connect = None
    if args.connect:
        host, _, port = args.connect.rpartition(":")
        connect = (host, int(port))
    client = Client(connect, context, args.forwarded_for)
    public, auth = args.public.rstrip("/"), args.auth.rstrip("/")
    good = True

    start = client.request("GET", f"{public}/api/v1/auth/login?returnTo=/")
    page, url = follow(client, start, f"{public}/api/v1/auth/login", f"{public}/")
    good &= check("sign-in page on the auth name", url.startswith(f"{auth}/realms/vibesoar/"))
    action = form_action(page.body, "kc-form-login")
    if action is None:
        raise ProbeError(f"no password form ({page.status})")
    password = secret_of(Path(args.users), args.user)
    page = client.request(
        "POST", action, urlencode({"username": args.user, "password": password, "credentialId": ""})
    )
    otp_action = form_action(page.body, "kc-otp-login-form")
    if otp_action is None:
        raise ProbeError(f"no one-time code form after the password ({page.status})")
    if args.published_seed:
        published = f"local-dev-only-totp-{args.user}".encode()
        page = client.request("POST", otp_action, urlencode({"otp": fresh_totp(published)}))
        refused = page.status == 200 and form_action(page.body, "kc-otp-login-form") is not None
        good &= check("the published one-time code seed is refused", refused, f"{page.status}")
        otp_action = form_action(page.body, "kc-otp-login-form") or otp_action
        time.sleep(QUICK_LOGIN_PAUSE_SECONDS)
    seed = base64.b32decode(secret_of(Path(args.seeds), args.user))
    answer = client.request("POST", otp_action, urlencode({"otp": fresh_totp(seed)}))
    landed, url = follow(client, answer, otp_action, f"{public}/api/v1/auth/callback")
    if not url.startswith(f"{public}/api/v1/auth/callback"):
        raise ProbeError(f"the generated one-time code did not sign in ({landed.status})")
    back = client.request("GET", url)
    good &= check(
        f"signed in as {args.user} with the generated one-time code seed",
        back.status == 303 and back.header("location").startswith(f"{public}/"),
        f"{back.status}",
    )
    me = client.request("GET", f"{public}/api/v1/me")
    good &= check("GET /api/v1/me", me.status == 200, f"{me.status}")
    out = client.request(
        "POST", f"{public}/api/v1/auth/logout", headers={"Origin": public, "Accept": "text/html"}
    )
    good &= check("sign-out", out.status in (200, 303), f"{out.status}")
    after = client.request("GET", f"{public}/api/v1/me")
    good &= check("signed out: GET /api/v1/me is 401", after.status == 401, f"{after.status}")
    return good


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--public", required=True)
    parser.add_argument("--auth", required=True)
    parser.add_argument("--user", default="rkeller")
    parser.add_argument("--users", required=True)
    parser.add_argument("--seeds", required=True)
    parser.add_argument("--cacert", action="append", default=[])
    parser.add_argument("--connect", default="")
    parser.add_argument("--forwarded-for", default="")
    parser.add_argument("--published-seed", action="store_true")
    args = parser.parse_args(argv)
    try:
        good = probe(args)
    except (ProbeError, OSError, http.client.HTTPException) as error:
        sys.stdout.write(f"FAIL signin probe: {type(error).__name__}: {error}\n")
        return 1
    sys.stdout.write("signin probe: ok\n" if good else "signin probe: FAILED\n")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
