"""``make demo-login`` (AN-124): the local demo's users, roles, passwords and current TOTP codes.

The values come only from the tracked realm export (``infra/keycloak/import/``), where every
password and TOTP secret is a published, fictional local-dev value (``infra/keycloak/README.md``).
A value without the published prefix is never printed: a realm whose users got their own
secrets (the homelab's ``homelab-init``, a bank's real realm) shows "not a published demo
value" instead. Nothing here contacts Keycloak or reads ``.env`` or a secrets file.

The code is RFC 6238 TOTP over the secret's raw bytes, as Keycloak computes it
(HmacSHA1, 6 digits, 30 s unless the credential says otherwise)."""

import argparse
import hashlib
import hmac
import json
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

REPO: Final = Path(__file__).resolve().parents[2]
REALM: Final = REPO / "infra/keycloak/import/vibesoar-realm.json"
PUBLISHED_PREFIX: Final = "local-dev-only-"
PUBLISHED_TOTP_PREFIX: Final = "local-dev-only-totp-"
NOT_PUBLISHED: Final = "(not a published demo value)"
FOOTER: Final = (
    "Fictional local-dev users only (infra/keycloak/README.md). Codes change every 30 s."
)
CLEAR_SCREEN: Final = "\033[2J\033[H"
HIDDEN_ROLES: Final = frozenset({"offline_access", "uma_authorization"})
DIGESTS: Final = {
    "HmacSHA1": hashlib.sha1,
    "HmacSHA256": hashlib.sha256,
    "HmacSHA512": hashlib.sha512,
}


@dataclass(frozen=True)
class Totp:
    secret: bytes
    digits: int
    period: int
    algorithm: str

    def code(self, at: float) -> str:
        counter = int(at) // self.period
        digest = hmac.new(self.secret, struct.pack(">Q", counter), DIGESTS[self.algorithm]).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
        return str(number % 10**self.digits).zfill(self.digits)

    def seconds_left(self, at: float) -> int:
        return self.period - int(at) % self.period


@dataclass(frozen=True)
class DemoUser:
    username: str
    roles: list[str]
    default_role: str
    groups: list[str]
    clearance: str
    password: str
    totp: Totp | None


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _first(attributes: dict[str, object], key: str) -> str:
    values = _strings(attributes.get(key))
    return values[0] if values else ""


def _totp(credential: dict[str, object]) -> Totp | None:
    secret = json.loads(_text(credential.get("secretData")) or "{}")
    value = _text(secret.get("value")) if isinstance(secret, dict) else ""
    if not value.startswith(PUBLISHED_TOTP_PREFIX):
        return None
    data = json.loads(_text(credential.get("credentialData")) or "{}")
    settings = data if isinstance(data, dict) else {}
    digits, period = settings.get("digits", 6), settings.get("period", 30)
    algorithm = _text(settings.get("algorithm")) or "HmacSHA1"
    if not isinstance(digits, int) or not isinstance(period, int) or algorithm not in DIGESTS:
        return None
    return Totp(value.encode(), digits, period, algorithm)


def _shown(role: str) -> bool:
    return role not in HIDDEN_ROLES and not role.startswith("default-roles")


def _user(raw: dict[str, object]) -> DemoUser:
    attributes = raw.get("attributes")
    attrs = attributes if isinstance(attributes, dict) else {}
    listed = raw.get("credentials")
    credentials = [c for c in listed if isinstance(c, dict)] if isinstance(listed, list) else []
    password = next((_text(c.get("value")) for c in credentials if c.get("type") == "password"), "")
    totp = next((_totp(c) for c in credentials if c.get("type") == "otp"), None)
    roles = [r for r in _strings(raw.get("realmRoles")) if _shown(r)]
    return DemoUser(
        username=_text(raw.get("username")),
        roles=roles,
        default_role=_first(attrs, "knots_default_role"),
        groups=[g.lstrip("/") for g in _strings(raw.get("groups"))],
        clearance=_first(attrs, "clearance"),
        password=password if password.startswith(PUBLISHED_PREFIX) else NOT_PUBLISHED,
        totp=totp,
    )


def load_users(realm: Path) -> list[DemoUser]:
    document = json.loads(realm.read_text(encoding="utf-8"))
    users = document.get("users", []) if isinstance(document, dict) else []
    return [_user(u) for u in users if isinstance(u, dict)]


def _roles(user: DemoUser) -> str:
    marked = [f"{r}*" if r == user.default_role else r for r in user.roles]
    return ", ".join(marked)


def render(users: list[DemoUser], at: float) -> str:
    rows = [("USER", "PASSWORD", "CODE", "VALID", "CLEARANCE", "ROLES (* = default)", "GROUPS")]
    for user in users:
        code = user.totp.code(at) if user.totp else NOT_PUBLISHED
        left = f"{user.totp.seconds_left(at)} s" if user.totp else ""
        groups = ", ".join(user.groups)
        rows.append(
            (user.username, user.password, code, left, user.clearance, _roles(user), groups)
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(row)).rstrip() for row in rows]
    return "\n".join([*lines, "", FOOTER]) + "\n"


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="demo-login", description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--realm", type=Path, default=REALM, help="realm export (default: the demo)"
    )
    parser.add_argument("--only", default="", help="comma-separated user names")
    parser.add_argument("--watch", action="store_true", help="refresh every second until Ctrl-C")
    parser.add_argument("--at", type=float, default=None, help="unix time of the codes (tests)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse(sys.argv[1:] if argv is None else argv)
    users = load_users(args.realm)
    wanted = {name.strip() for name in args.only.split(",") if name.strip()}
    if wanted:
        users = [u for u in users if u.username in wanted]
        missing = sorted(wanted - {u.username for u in users})
        if missing:
            sys.stderr.write(f"demo-login: no such demo user: {', '.join(missing)}\n")
            return 2
    if not args.watch:
        sys.stdout.write(render(users, time.time() if args.at is None else args.at))
        return 0
    try:
        while True:
            sys.stdout.write(CLEAR_SCREEN + render(users, time.time()))
            sys.stdout.flush()
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
