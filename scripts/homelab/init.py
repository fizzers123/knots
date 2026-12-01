"""make homelab-init (LV-050, H3): the homelab stack's configuration from one file.

Creates or updates ``infra/homelab/.env.homelab`` from ``.env.homelab.example``:

- keeps every setting the user changed and every secret generated before;
- generates the secrets that are missing (or still a published ``local-dev-only`` value):
  the PostgreSQL owner, app, worker and audit passwords and the Keycloak admin password;
- derives the browser-facing URLs, the https port suffix, the API's accepted MFA methods
  and the reset's database URL from the settings;
- writes ``infra/homelab/secrets/demo-users.txt`` with a generated password for every
  user of the demo realm (kept on later runs; new users get one);
- writes ``infra/homelab/secrets/demo-totp.txt`` with a generated one-time code seed
  (base32, HMAC-SHA1, 6 digits, 30 s) for every user of the demo realm, kept the same way:
  ``make homelab-up`` puts them into Keycloak in place of the seeds the realm export
  publishes (GP-008), so a demo login needs a secret that is not in the repository;
- checks the upstream proxy setting (``KNOTS_UPSTREAM_PROXY``, a TLS-terminating reverse
  proxy in front of Caddy) and derives what Caddy needs from it;
- checks the connector egress settings (AN-037: ``KNOTS_CONNECTOR_EGRESS_ALLOWLIST``,
  ``KNOTS_CONNECTOR_EGRESS_DENIED``, ``KNOTS_CONNECTOR_CA_FILE``, ``KNOTS_CONNECTOR_HOST``)
  and derives the networks no connector reaches (the edge network plus the denied ones);
- checks the homelab's CTI source (AN-039: ``KNOTS_CTI_TAXII_URL``,
  ``KNOTS_CTI_READ_COLLECTION``, ``KNOTS_CTI_INSTANCE_ID``, ``KNOTS_CTI_TOKEN_FILE``): all
  four or none, the server's name on the connector allowlist, the token a private file of
  ``infra/homelab/secrets/`` (read here to check its shape, never printed).

Every file is written atomically with mode 0600 (directories 0700). New secrets are printed
once, and only when standard output is a terminal (AN-056, NFR-08); otherwise, for example
in a deploy script's log, the output names each new secret (its key or demo login) and the
0600 file that holds it, never the value. ``SHOW_SECRETS=yes`` asks for the values
explicitly and is refused without a terminal; ``SHOW_SECRETS=no`` names them on a terminal
too. Nothing else ever prints them. Standard library only, so it runs before
``make setup``. ``--set KEY=VALUE`` changes one setting first (``make homelab-mfa-off``
uses it).
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO

ROOT = Path(__file__).resolve().parents[2]
HOMELAB = ROOT / "infra" / "homelab"
EXAMPLE = HOMELAB / ".env.homelab.example"
DEFAULT_ENV = HOMELAB / ".env.homelab"
REALM = ROOT / "infra" / "keycloak" / "import" / "vibesoar-realm.json"

SECRETS = (
    "VIBESOAR_DB_PASSWORD",
    "VIBESOAR_APP_DB_PASSWORD",
    "VIBESOAR_WORKER_DB_PASSWORD",
    "VIBESOAR_AUDIT_DB_PASSWORD",
    "VIBESOAR_KEYCLOAK_ADMIN_PASSWORD",
)
PUBLISHED_MARKERS = ("local-dev-only", "change-me")
MFA_AMR = {
    "on": ["otp", "mfa", "hwk", "swk"],
    "off": ["otp", "mfa", "hwk", "swk"],
}
"""The second factors per ``KNOTS_MFA``. ``make homelab-mfa-off`` no longer counts a
password as a second factor: the API's explicit demo switch
(``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY``, LV-040) accepts the password-only sign-in, records
it as demo-no-mfa and the web app says "Demo: no MFA"."""
DEMO_PASSWORD_ONLY_ACK = "mfa-off-demo-only"  # noqa: S105 - an acknowledgement, no secret
DEVELOPER_PROJECT = "knots"
LEGACY_DEVELOPER_PROJECT = "vibesoar"
FORBIDDEN_PROJECTS = frozenset({DEVELOPER_PROJECT, LEGACY_DEVELOPER_PROJECT})
"""The local stack's compose project (infra/docker-compose.yml) and its name before OS-014
(scripts/knots_move/projects.sh): a homelab never shares a project with it."""
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"^(?=.{{1,253}}$){LABEL}(\.{LABEL})+$")
PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
CERT_PATH = re.compile(r"^/etc/caddy/certs/[A-Za-z0-9_.-]+$")
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.,:/@%+=-]*$")
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # noqa: S105 - an alphabet, no secret
SEED_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
"""Keycloak keeps an OTP secret as text and uses its UTF-8 bytes as the HMAC key."""
SEED_CHARS = 25
"""About 149 bits (RFC 4226 asks for at least 128); 25 bytes are 40 base32 characters."""
RAW_SEED = re.compile(r"^[A-Za-z0-9]{20,64}$")
DEMO_HOSTS = ("localhost", "*.localhost", "*.home.arpa", "*.internal", "*.lan", "*.test")
"""The API's default ``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_HOSTS`` (auth/settings.py): names no
public DNS resolves. Codes off is refused for any other name, here and in the API."""
CONNECTOR_CA_DIR = HOMELAB / "connector-ca"
"""Mounted read-only at /run/knots/connector-ca in the API and the worker (AN-037)."""
PUBLIC_CERTIFICATES_MODE = 0o755
CONNECTOR_CA_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\.(pem|crt)$")
CONNECTOR_CA_MAX_BYTES = 1024 * 1024
"""As ``vibesoar_connector_sdk.ca_bundle.MAX_CA_FILE_BYTES``; the processes check the rest."""
MOCK_WORLD = "mock-world"
"""The only single-label name a connector may call: the demo's compose service."""
UPSTREAM_MIN_PREFIX = {4: 24, 6: 64}
"""``KNOTS_UPSTREAM_PROXY`` names the proxy's addresses, never a wide network."""
SECRETS_DIR = HOMELAB / "secrets"
CTI_KEYS = (
    "KNOTS_CTI_TAXII_URL",
    "KNOTS_CTI_READ_COLLECTION",
    "KNOTS_CTI_INSTANCE_ID",
    "KNOTS_CTI_TOKEN_FILE",
)
"""The homelab's CTI source (AN-039): all four or none."""
CTI_URL = re.compile(
    rf"^https://(?P<host>{LABEL}(?:\.{LABEL})+):(?P<port>[0-9]{{1,5}})"
    r"(?P<path>(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*){1,8})/$"
)
"""``https://<name>:<port>/<api root>/``: a subset of the ``connectors`` domain's CON2 grammar
(no credentials, query, fragment, escape or dot segment), with the port and the API root."""
CTI_COLLECTION = re.compile(r"^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$")
"""One plain path segment, as the broker renders ``| segment`` (CG4)."""
CTI_INSTANCE_ID = re.compile(r"^(?=.{3,40}$)[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
"""A slug that is also one segment of every secrets provider's reference grammar."""
CTI_MOCK_INSTANCE = "cti-mock"
CTI_RESERVED = frozenset(
    {"cti-mock", "audit", "mock-world", "scenario-db", "cyberark", "entra-pim", "portal"}
)
"""Never an instance id: the mock's, KNOTS's own secret namespaces and the code connectors
(a segment of the secret reference must not name another owner, CON1)."""
CONNECTOR_INSTANCES = ROOT / "config" / "connectors" / "demo-v2" / "instances.yaml"
CTI_TOKEN_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
CTI_TOKEN = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
"""RFC 6750 ``b64token``: what a Bearer header may carry."""
CTI_TOKEN_MAX_BYTES = 4096
CTI_OWN_FILES = frozenset({"demo-users.txt", "demo-totp.txt"})


class ConfigError(ValueError):
    """A setting that cannot work; the message names the setting, never a secret."""


def parse_env(text: str) -> dict[str, str]:
    """``KEY=VALUE`` lines; a value in single quotes is taken literally."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == "'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def quote(value: str) -> str:
    """Shell- and compose-safe: plain when it can be, else in single quotes."""
    if SAFE_VALUE.match(value):
        return value
    if "'" in value:
        raise ConfigError("a value must not contain a single quote")
    return f"'{value}'"


def render(template: str, values: dict[str, str]) -> str:
    """The template's lines with ``values``; keys the template lacks are appended."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in template.splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key = line.partition("=")[0].strip()
            seen.add(key)
            out.append(f"{key}={quote(values.get(key, ''))}")
        else:
            out.append(raw)
    extra = [key for key in values if key not in seen]
    if extra:
        out.append("")
        out.append("# --- Your additions (kept by make homelab-init) ---")
        out.extend(f"{key}={quote(values[key])}" for key in extra)
    return "\n".join(out) + "\n"


def is_published(value: str) -> bool:
    return not value or any(marker in value for marker in PUBLISHED_MARKERS)


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def new_password() -> str:
    """Typeable on a phone: four groups of five, about 98 bits."""
    groups = ("".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(5)) for _ in range(4))
    return "-".join(groups)


def _port(values: dict[str, str], key: str) -> int:
    raw = values.get(key, "")
    if not raw.isdigit() or not 1 <= int(raw) <= 65535:
        raise ConfigError(f"{key} must be a port number")
    return int(raw)


def docker_gateway(subnet: ipaddress.IPv4Network) -> ipaddress.IPv4Address:
    """Docker gives a network's gateway its subnet's first host address."""
    return next(subnet.hosts())


def validate(values: dict[str, str]) -> None:
    for key in ("KNOTS_HOSTNAME", "KNOTS_AUTH_HOSTNAME"):
        if not HOSTNAME.match(values.get(key, "")):
            raise ConfigError(f"{key} must be a lower-case DNS name with a dot")
    if values["KNOTS_HOSTNAME"] == values["KNOTS_AUTH_HOSTNAME"]:
        raise ConfigError("KNOTS_HOSTNAME and KNOTS_AUTH_HOSTNAME must differ")
    http, https = _port(values, "KNOTS_HTTP_PORT"), _port(values, "KNOTS_HTTPS_PORT")
    reset_pg = _port(values, "KNOTS_RESET_PG_PORT")
    reset_world = _port(values, "KNOTS_RESET_WORLD_PORT")
    if len({http, https, reset_pg, reset_world}) != 4:
        raise ConfigError("the four KNOTS_*_PORT settings must differ")
    try:
        ipaddress.ip_address(values.get("KNOTS_BIND_ADDRESS", ""))
    except ValueError:
        raise ConfigError("KNOTS_BIND_ADDRESS must be an IP address") from None
    project = values.get("KNOTS_COMPOSE_PROJECT", "")
    if not PROJECT.match(project) or project in FORBIDDEN_PROJECTS:
        raise ConfigError(
            "KNOTS_COMPOSE_PROJECT must be a compose project name, "
            f"neither {DEVELOPER_PROJECT} nor {LEGACY_DEVELOPER_PROJECT}"
        )
    if not TAG.match(values.get("KNOTS_IMAGE_TAG", "")):
        raise ConfigError("KNOTS_IMAGE_TAG must be a Docker image tag")
    if values.get("KNOTS_MFA") not in MFA_AMR:
        raise ConfigError("KNOTS_MFA must be on or off")
    if values.get("KNOTS_EDITOR", "off") not in ("on", "off"):
        raise ConfigError("KNOTS_EDITOR must be on or off")
    if values["KNOTS_MFA"] == "off" and not all(
        is_demo_host(values[key]) for key in ("KNOTS_HOSTNAME", "KNOTS_AUTH_HOSTNAME")
    ):
        raise ConfigError(
            "KNOTS_MFA=off (password only) is refused for public names: both names must be "
            "demo names (*.home.arpa, *.localhost, *.internal, *.lan, *.test)"
        )
    tls = values.get("KNOTS_TLS", "").split()
    if tls != ["internal"] and not (len(tls) == 2 and all(CERT_PATH.match(p) for p in tls)):
        raise ConfigError(
            "KNOTS_TLS must be internal or '/etc/caddy/certs/<cert> /etc/caddy/certs/<key>'"
        )
    try:
        subnet = ipaddress.ip_network(values.get("KNOTS_EDGE_SUBNET", ""))
        pool = ipaddress.ip_network(values.get("KNOTS_EDGE_RANGE", ""))
        proxy = ipaddress.ip_address(values.get("KNOTS_PROXY_IP", ""))
    except ValueError:
        raise ConfigError("KNOTS_EDGE_SUBNET, KNOTS_EDGE_RANGE and KNOTS_PROXY_IP") from None
    if not (
        isinstance(subnet, ipaddress.IPv4Network)
        and isinstance(pool, ipaddress.IPv4Network)
        and pool.subnet_of(subnet)
        and proxy in subnet
        and proxy not in pool
        and proxy not in (subnet.network_address, subnet.broadcast_address)
        and proxy != docker_gateway(subnet)
    ):
        raise ConfigError(
            "KNOTS_PROXY_IP must lie in KNOTS_EDGE_SUBNET, outside KNOTS_EDGE_RANGE and not "
            "be the gateway (the subnet's first address); the range must lie in the subnet"
        )
    upstream_proxies(values)


def _csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def connector_allowlist(values: dict[str, str]) -> list[str]:
    """``KNOTS_CONNECTOR_EGRESS_ALLOWLIST``: exact host names. The homelab is stricter than
    ``EgressPolicy``: no address, network or ``.suffix`` entry (a listed network would lift
    the denied ranges, and the compose network carries PostgreSQL and Keycloak), no
    single-label name but ``mock-world`` (the other compose services), not KNOTS's own
    names."""
    entries = _csv(values.get("KNOTS_CONNECTOR_EGRESS_ALLOWLIST", ""))
    if not entries:
        raise ConfigError("KNOTS_CONNECTOR_EGRESS_ALLOWLIST must name at least one host")
    own = {values.get("KNOTS_HOSTNAME", ""), values.get("KNOTS_AUTH_HOSTNAME", "")}
    for position, entry in enumerate(entries, start=1):
        if entry == MOCK_WORLD:
            continue
        labels = entry.split(".")
        if not HOSTNAME.match(entry) or labels[-1].isdigit():
            raise ConfigError(
                f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST: entry {position} must be an exact "
                "lower-case DNS name with a dot (no address, network, wildcard or suffix)"
            )
        if entry in own:
            raise ConfigError(
                f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST: entry {position} is KNOTS's own name"
            )
    return list(dict.fromkeys(entries))


def connector_denied(values: dict[str, str]) -> list[str]:
    """The networks no connector reaches (``VIBESOAR_CONNECTOR_EGRESS_DENIED``, CN-R4): the
    edge network (Caddy, the web app, the API, Keycloak), always, plus
    ``KNOTS_CONNECTOR_EGRESS_DENIED``."""
    found = [str(ipaddress.ip_network(values["KNOTS_EDGE_SUBNET"]))]
    for position, entry in enumerate(_csv(values.get("KNOTS_CONNECTOR_EGRESS_DENIED", "")), 1):
        try:
            found.append(str(ipaddress.ip_network(entry, strict=True)))
        except ValueError:
            raise ConfigError(
                f"KNOTS_CONNECTOR_EGRESS_DENIED: entry {position} must be a network with its "
                "network address (CIDR)"
            ) from None
    return list(dict.fromkeys(found))


def connector_ca_file(values: dict[str, str], ca_dir: Path) -> str:
    """``KNOTS_CONNECTOR_CA_FILE``: a file name in ``ca_dir``, readable by the containers'
    user, with certificates and no private key. The API and the worker check the rest at
    start (CA certificates only, valid now) and refuse to start otherwise."""
    name = values.get("KNOTS_CONNECTOR_CA_FILE", "")
    if not name:
        return ""
    if not CONNECTOR_CA_NAME.match(name):
        raise ConfigError(
            "KNOTS_CONNECTOR_CA_FILE must be a file name (.pem or .crt) in "
            "infra/homelab/connector-ca/, not a path"
        )
    path = ca_dir / name
    try:
        info = path.lstat()
    except OSError:
        raise ConfigError(f"KNOTS_CONNECTOR_CA_FILE: no {name} in {ca_dir}") from None
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"KNOTS_CONNECTOR_CA_FILE: {name} must be a regular file, no link")
    if not info.st_mode & 0o004:
        raise ConfigError(
            f"KNOTS_CONNECTOR_CA_FILE: {name} must be readable by the containers' user "
            "(chmod 0644; a CA certificate is public)"
        )
    if info.st_size > CONNECTOR_CA_MAX_BYTES:
        raise ConfigError(f"KNOTS_CONNECTOR_CA_FILE: {name} is larger than 1 MiB")
    data = path.read_bytes()
    if b"PRIVATE KEY" in data:
        raise ConfigError(f"KNOTS_CONNECTOR_CA_FILE: {name} holds a private key; remove it")
    if b"-----BEGIN CERTIFICATE-----" not in data:
        raise ConfigError(f"KNOTS_CONNECTOR_CA_FILE: {name} holds no PEM certificate")
    return name


def connector_host(values: dict[str, str], allowlist: list[str], denied: list[str]) -> str:
    """``KNOTS_CONNECTOR_HOST``: one ``<name>=<address>`` host entry for a product name
    without a DNS record Docker resolves. The name is exact and on the allowlist; the
    address is a unicast address outside the denied networks."""
    raw = values.get("KNOTS_CONNECTOR_HOST", "")
    if not raw:
        return ""
    name, sep, address_raw = raw.partition("=")
    if not sep or name == MOCK_WORLD or name not in allowlist:
        raise ConfigError(
            "KNOTS_CONNECTOR_HOST must be <name>=<address> with a name of "
            "KNOTS_CONNECTOR_EGRESS_ALLOWLIST (not mock-world)"
        )
    try:
        address = ipaddress.ip_address(address_raw)
    except ValueError:
        raise ConfigError("KNOTS_CONNECTOR_HOST: the address must be an IP address") from None
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
    ):
        raise ConfigError("KNOTS_CONNECTOR_HOST: the address cannot be a product's address")
    if any(address in ipaddress.ip_network(net) for net in denied):
        raise ConfigError(
            "KNOTS_CONNECTOR_HOST: the address lies in a network connectors never reach "
            "(KNOTS_EDGE_SUBNET or KNOTS_CONNECTOR_EGRESS_DENIED)"
        )
    return f"{name}={address}"


def validate_connectors(values: dict[str, str], ca_dir: Path) -> None:
    allowlist = connector_allowlist(values)
    denied = connector_denied(values)
    connector_ca_file(values, ca_dir)
    connector_host(values, allowlist, denied)


def connector_ids(instances: Path = CONNECTOR_INSTANCES) -> frozenset[str]:
    """The connector ids of demo version 2's instances (the top-level keys under
    ``instances:``), read without a YAML parser: init runs before ``make setup``."""
    try:
        text = instances.read_text(encoding="utf-8")
    except OSError:
        return frozenset()
    return frozenset(re.findall(r"^  ([a-z][a-z0-9_-]*):", text, flags=re.MULTILINE))


def token_refusal(raw: bytes) -> str | None:
    """Why the bytes of a token file are not one bare token, as a reason code, or ``None``.
    The file holds the token alone, on one line, with an optional trailing newline (no
    ``KEY=`` prefix): ``cti_token_empty``, ``cti_token_multiline`` (a second line, also an
    empty one), ``cti_token_whitespace`` (a space, tab or carriage return anywhere),
    ``cti_token_invalid`` (anything but RFC 6750 ``b64token``, so also ``KEY=value``)."""
    body = raw[:-1] if raw.endswith(b"\n") else raw
    if not body.strip():
        return "cti_token_empty"
    if b"\n" in body:
        return "cti_token_multiline"
    if any(chr(c).isspace() for c in body):
        return "cti_token_whitespace"
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        return "cti_token_invalid"
    return None if CTI_TOKEN.fullmatch(text) else "cti_token_invalid"


def _token_error(code: str, name: str, why: str) -> ConfigError:
    return ConfigError(f"KNOTS_CTI_TOKEN_FILE refused: {code} ({name}: {why})")


TOKEN_WHY = {
    "cti_token_empty": "the file is empty",
    "cti_token_multiline": "the token must be the only line",
    "cti_token_whitespace": "the token must not contain spaces, tabs or carriage returns",
    "cti_token_invalid": "the bare token only (letters, digits and -._~+/, no KEY= prefix)",
}


def cti_token(path: Path) -> str:
    """The token in ``path``: a regular file of this user, readable by nobody else, the
    bare token on one line. The value is returned, never printed; every message names the
    file and a reason code only."""
    name = path.name
    try:
        info = path.lstat()
    except OSError:
        raise _token_error("cti_token_missing", name, f"no such file in {path.parent}") from None
    if not stat.S_ISREG(info.st_mode):
        raise _token_error("cti_token_not_a_file", name, "a regular file, no link")
    if info.st_uid != os.getuid():
        raise _token_error("cti_token_not_yours", name, "it must belong to you")
    if info.st_mode & 0o077:
        raise _token_error(
            "cti_token_readable_by_others", name, f"others can read it; chmod 0600 {path}"
        )
    if info.st_size > CTI_TOKEN_MAX_BYTES:
        raise _token_error("cti_token_too_large", name, "at most 4 KiB")
    raw = path.read_bytes()
    code = token_refusal(raw)
    if code is not None:
        raise _token_error(code, name, TOKEN_WHY[code])
    body = raw[:-1] if raw.endswith(b"\n") else raw
    return body.decode("ascii")


def cti_source(
    values: dict[str, str], secrets_dir: Path, instances: Path = CONNECTOR_INSTANCES
) -> dict[str, str]:
    """The homelab's CTI source (AN-039): empty when none of the four settings is set,
    else the four checked values. A partial set, a server that is not on the connector
    allowlist, a collection id that is not one plain segment, the mock's instance id or a
    token file that others can read is refused."""
    given = {key: values.get(key, "") for key in CTI_KEYS}
    if not any(given.values()):
        return {}
    missing = [key for key, value in given.items() if not value]
    if missing:
        raise ConfigError(
            "the CTI source needs all four of KNOTS_CTI_TAXII_URL, KNOTS_CTI_READ_COLLECTION, "
            "KNOTS_CTI_INSTANCE_ID and KNOTS_CTI_TOKEN_FILE, or none; missing: "
            + ", ".join(missing)
        )
    match = CTI_URL.fullmatch(given["KNOTS_CTI_TAXII_URL"])
    if match is None or not 0 < int(match.group("port")) < 65536:
        raise ConfigError(
            "KNOTS_CTI_TAXII_URL must be https://<name>:<port>/<api root>/ (a lower-case DNS "
            "name, a port, plain path segments, the closing slash; no credentials or query)"
        )
    host = match.group("host")
    if (
        host.split(".")[-1].isdigit()
        or host not in connector_allowlist(values)
        or (host == MOCK_WORLD)
    ):
        raise ConfigError(
            "KNOTS_CTI_TAXII_URL: its host name must be on KNOTS_CONNECTOR_EGRESS_ALLOWLIST"
        )
    if not CTI_COLLECTION.fullmatch(given["KNOTS_CTI_READ_COLLECTION"]) or set(
        given["KNOTS_CTI_READ_COLLECTION"]
    ) <= {"."}:
        raise ConfigError(
            "KNOTS_CTI_READ_COLLECTION must be one collection id: one plain path segment"
        )
    instance_id = given["KNOTS_CTI_INSTANCE_ID"]
    if not CTI_INSTANCE_ID.fullmatch(instance_id):
        raise ConfigError(
            "KNOTS_CTI_INSTANCE_ID must be a lower-case slug of 3 to 40 characters "
            "(letters, digits, single hyphens)"
        )
    if instance_id in CTI_RESERVED or instance_id in connector_ids(instances):
        raise ConfigError(
            f"KNOTS_CTI_INSTANCE_ID must not be {instance_id}: the mock world's instance, a "
            "connector id or one of KNOTS's own secret namespaces"
        )
    name = given["KNOTS_CTI_TOKEN_FILE"]
    if not CTI_TOKEN_NAME.fullmatch(name) or name in CTI_OWN_FILES:
        raise ConfigError(
            "KNOTS_CTI_TOKEN_FILE must be a file name in infra/homelab/secrets/, not a path "
            "and not one of make homelab-init's own files"
        )
    cti_token(secrets_dir / name)
    return given


def cti_reference(instance_id: str) -> str:
    """The secret reference of the external instance's reader: never the mock's
    ``taxii-cti/api-token``."""
    return f"taxii-cti/{instance_id}/api-token"


def is_demo_host(name: str) -> bool:
    return any(
        name == pattern or (pattern.startswith("*.") and name.endswith(pattern[1:]))
        for pattern in DEMO_HOSTS
    )


def upstream_proxies(values: dict[str, str]) -> list[str]:
    """``KNOTS_UPSTREAM_PROXY``: the addresses (or narrow networks) of a reverse proxy in
    front of Caddy, as Caddy sees them; empty for none. Caddy believes ``X-Forwarded-For``
    from these and from nobody else, so an entry that also covers Caddy itself, Docker's
    gateway of the edge network (the host's own connections come from there: the subnet's
    first address, or on Docker 29 the first address of KNOTS_EDGE_RANGE), the containers'
    range, loopback or a wide network is refused."""
    raw = values.get("KNOTS_UPSTREAM_PROXY", "")
    entries = [part for part in re.split(r"[\s,]+", raw) if part]
    if not entries:
        return []
    subnet = ipaddress.ip_network(values["KNOTS_EDGE_SUBNET"])
    pool = ipaddress.ip_network(values["KNOTS_EDGE_RANGE"])
    own = {
        "the gateway of KNOTS_EDGE_SUBNET": subnet.network_address + 1,
        "Caddy (KNOTS_PROXY_IP)": ipaddress.ip_address(values["KNOTS_PROXY_IP"]),
    }
    found: list[str] = []
    for entry in entries:
        try:
            net = ipaddress.ip_network(entry, strict=True)
        except ValueError:
            raise ConfigError(
                "KNOTS_UPSTREAM_PROXY must list IP addresses or networks (with their network "
                f"address), separated by commas: {entry!r}"
            ) from None
        if net.prefixlen < UPSTREAM_MIN_PREFIX[net.version]:
            raise ConfigError(
                "KNOTS_UPSTREAM_PROXY must name the proxy's addresses, not a network wider "
                f"than /{UPSTREAM_MIN_PREFIX[net.version]}: {entry}"
            )
        if net.is_loopback or net.is_unspecified or net.is_multicast or net.is_link_local:
            raise ConfigError(f"KNOTS_UPSTREAM_PROXY: {entry} cannot be a proxy's address")
        for name, address in own.items():
            if address in net:
                raise ConfigError(f"KNOTS_UPSTREAM_PROXY must not cover {name}: {entry}")
        if net.overlaps(pool):
            raise ConfigError(
                "KNOTS_UPSTREAM_PROXY must not overlap KNOTS_EDGE_RANGE (the containers and, on "
                f"newer Docker, the gateway): {entry}"
            )
        found.append(str(net) if net.num_addresses > 1 else str(net.network_address))
    return found


def derive(values: dict[str, str]) -> dict[str, str]:
    """The URLs and values that follow from the settings."""
    https = int(values["KNOTS_HTTPS_PORT"])
    suffix = "" if https == 443 else f":{https}"
    derived = dict(values)
    derived["KNOTS_HTTPS_SUFFIX"] = suffix
    derived["KNOTS_PUBLIC_URL"] = f"https://{values['KNOTS_HOSTNAME']}{suffix}"
    derived["KNOTS_AUTH_URL"] = f"https://{values['KNOTS_AUTH_HOSTNAME']}{suffix}"
    derived["KNOTS_API_MFA_AMR_VALUES"] = json.dumps(
        MFA_AMR[values["KNOTS_MFA"]], separators=(",", ":")
    )
    off = values["KNOTS_MFA"] == "off"
    derived["KNOTS_API_DEMO_PASSWORD_ONLY"] = "true" if off else "false"
    derived["KNOTS_API_DEMO_PASSWORD_ONLY_ACK"] = DEMO_PASSWORD_ONLY_ACK if off else ""
    proxies = upstream_proxies(values)
    derived["KNOTS_UPSTREAM_MODE"] = "on" if proxies else "off"
    derived["KNOTS_CADDY_TRUSTED_PROXIES"] = " ".join(proxies)
    derived["KNOTS_CONNECTOR_EGRESS_ALLOWLIST"] = ",".join(connector_allowlist(values))
    derived["KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS"] = ",".join(connector_denied(values))
    derived["VIBESOAR_DATABASE_URL"] = (
        f"postgresql://vibesoar:{values['VIBESOAR_DB_PASSWORD']}"
        f"@127.0.0.1:{values['KNOTS_RESET_PG_PORT']}/vibesoar"
    )
    return derived


def realm_users(realm: Path) -> list[str]:
    data = json.loads(realm.read_text(encoding="utf-8"))
    users = data.get("users", []) if isinstance(data, dict) else []
    names = [u.get("username") for u in users if isinstance(u, dict)]
    return sorted(n for n in names if isinstance(n, str) and n)


def new_seed() -> str:
    """A one-time code seed as an authenticator app takes it (base32 of the raw secret)."""
    raw = "".join(secrets.choice(SEED_ALPHABET) for _ in range(SEED_CHARS))
    return base64.b32encode(raw.encode("ascii")).decode("ascii")


def seed_secret(seed: str) -> str | None:
    """The raw secret Keycloak stores for a base32 seed; ``None`` if it is not one of ours."""
    try:
        raw = base64.b32decode(seed, casefold=False).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    return raw if RAW_SEED.match(raw) else None


def is_published_seed(seed: str) -> bool:
    """Missing, malformed or the realm export's (``local-dev-only-totp-<user>``)."""
    return seed_secret(seed) is None or is_published(seed)


def read_users(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    users: dict[str, str] = {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) >= 2 and not parts[0].startswith("#"):
            users[parts[0]] = parts[1]
    return users


def write_private(path: Path, text: str) -> None:
    """Atomically, mode 0600, in a directory created with mode 0700."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    path.chmod(0o600)


def overlapping_networks(values: dict[str, str]) -> list[str]:
    """Docker networks (other than this project's) whose subnet overlaps the edge subnet."""
    docker = shutil.which("docker")
    if docker is None:
        return []
    edge = ipaddress.ip_network(values["KNOTS_EDGE_SUBNET"])
    own = f"{values['KNOTS_COMPOSE_PROJECT']}_edge"
    try:
        ids = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [docker, "network", "ls", "-q"], capture_output=True, text=True, check=True, timeout=20
        ).stdout.split()
        if not ids:
            return []
        out = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [
                docker,
                "network",
                "inspect",
                "--format",
                "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}",
                *ids,
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found: list[str] = []
    for line in out.splitlines():
        name, *subnets = line.split()
        if name == own:
            continue
        for raw in subnets:
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue
            if isinstance(net, ipaddress.IPv4Network) and net.overlaps(edge):
                found.append(f"{name} ({raw})")
    return found


def init(
    env_path: Path,
    sets: list[str],
    realm: Path,
    users_path: Path,
    connector_ca_dir: Path = CONNECTOR_CA_DIR,
    instances: Path = CONNECTOR_INSTANCES,
) -> dict[str, str]:
    """Writes the env and users files; returns the newly generated secrets by name.

    The connector CA folder holds public certificates only, read by the containers' user
    (``PUBLIC_CERTIFICATES_MODE``, not a secrets folder). The CTI token file sits next to
    the demo users' files (``infra/homelab/secrets/``)."""
    template = EXAMPLE.read_text(encoding="utf-8")
    defaults = parse_env(template)
    current = parse_env(env_path.read_text(encoding="utf-8")) if env_path.exists() else {}
    values = {**defaults, **{k: v for k, v in current.items() if v or k not in defaults}}
    for item in sets:
        key, sep, value = item.partition("=")
        if not sep or key not in defaults:
            raise ConfigError(f"--set needs KEY=VALUE with a key of the example file: {key}")
        values[key] = value
    fresh: dict[str, str] = {}
    for key in SECRETS:
        if is_published(values.get(key, "")):
            values[key] = fresh[key] = new_secret()
    validate(values)
    connector_ca_dir.mkdir(mode=PUBLIC_CERTIFICATES_MODE, parents=True, exist_ok=True)
    validate_connectors(values, connector_ca_dir)
    cti_source(values, users_path.parent, instances)
    values = derive(values)
    write_private(env_path, render(template, values))

    users = read_users(users_path)
    for name in realm_users(realm):
        if is_published(users.get(name, "")):
            users[name] = fresh[f"demo user {name}"] = new_password()
    lines = [
        "# Demo users' passwords of the homelab realm (make homelab-init). 0600, never commit."
    ]
    lines += [f"{name} {password}" for name, password in sorted(users.items())]
    write_private(users_path, "\n".join(lines) + "\n")
    (HOMELAB / "certs").mkdir(mode=0o700, exist_ok=True)
    return fresh


def init_seeds(realm: Path, seeds_path: Path) -> dict[str, str]:
    """Writes the seeds file (GP-008); returns the newly generated seeds by name.

    One seed per user of the demo realm, kept on later runs; a user without one, or with a
    malformed or published one, gets a new seed."""
    fresh: dict[str, str] = {}
    seeds = read_users(seeds_path)
    for name in realm_users(realm):
        if is_published_seed(seeds.get(name, "")):
            seeds[name] = fresh[f"demo code {name}"] = new_seed()
    lines = [
        "# One-time code seeds of the homelab realm's demo users (make homelab-init): base32,",
        "# HMAC-SHA1, 6 digits, 30 s; make homelab-up puts them into Keycloak. 0600, never commit.",
    ]
    lines += [f"{name} {seed}" for name, seed in sorted(seeds.items())]
    write_private(seeds_path, "\n".join(lines) + "\n")
    return fresh


def check_cti(env_path: Path, secrets_dir: Path) -> int:
    """``--check-cti``: the CTI source of ``env_path`` checked as ``init`` checks it (the
    token file included), before ``make homelab-reset`` places the token. Exit 0 with
    nothing set, or with a complete, valid set; 2 otherwise."""
    try:
        values = parse_env(env_path.read_text(encoding="utf-8"))
    except OSError:
        sys.stderr.write(f"homelab-init: no {env_path}: run make homelab-init first\n")
        return 2
    try:
        found = cti_source(values, secrets_dir)
    except ConfigError as error:
        sys.stderr.write(f"homelab-init: {error}\n")
        return 2
    if found:
        reference = cti_reference(found["KNOTS_CTI_INSTANCE_ID"])
        sys.stdout.write(f"homelab-init: CTI source checked, secret reference {reference}\n")
    return 0


SHOW_SECRETS = "SHOW_SECRETS"


def shows_values(out: TextIO, environ: Mapping[str, str]) -> bool:
    """Whether the new secrets' values may be printed to ``out`` (AN-056, NFR-08).

    Only to a terminal: a deploy script under nohup writes standard output to a log file.
    ``SHOW_SECRETS=yes`` asks for them and is refused without a terminal, ``no`` names them
    only; any other value is refused, so a typo never prints a value."""
    choice = environ.get(SHOW_SECRETS, "").strip().lower()
    if choice not in ("", "yes", "no"):
        raise ConfigError(f"{SHOW_SECRETS} must be yes or no")
    terminal = out.isatty()
    if choice == "yes" and not terminal:
        raise ConfigError(
            f"{SHOW_SECRETS}=yes refused: standard output is not a terminal, so the values would"
            " land in a file or log; run it at a terminal, or read them from the 0600 files"
        )
    return terminal and choice != "no"


def secret_file(name: str, env_path: Path, users_path: Path, seeds_path: Path) -> Path:
    """The 0600 file that holds the new secret ``name`` (a key of ``init``'s result)."""
    if name.startswith("demo user "):
        return users_path
    if name.startswith("demo code "):
        return seeds_path
    return env_path


def write_fresh(
    out: TextIO, fresh: dict[str, str], show: bool, env_path: Path, users: Path, seeds: Path
) -> None:
    """The new secrets: their values once (``show``), or their names and files only."""
    width = max(len(name) for name in fresh)
    if show:
        out.write("\nNew secrets, shown this once (also in the 0600 files above,\n")
        out.write(f"{users} and\n{seeds}; a demo code is the base32 seed for an\n")
        out.write("authenticator app: HMAC-SHA1, 6 digits, 30 s):\n")
        for name, value in fresh.items():
            out.write(f"  {name.ljust(width)}  {value}\n")
        return
    out.write("\nNew secrets, values not shown (standard output is not a terminal, or\n")
    out.write(f"{SHOW_SECRETS}=no); each is in the 0600 file named (a demo code is the base32\n")
    out.write("seed for an authenticator app: HMAC-SHA1, 6 digits, 30 s):\n")
    for name in fresh:
        out.write(f"  {name.ljust(width)}  in {secret_file(name, env_path, users, seeds)}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV)
    parser.add_argument("--users", type=Path, default=HOMELAB / "secrets" / "demo-users.txt")
    parser.add_argument("--totp", type=Path, default=HOMELAB / "secrets" / "demo-totp.txt")
    parser.add_argument("--realm", type=Path, default=REALM)
    parser.add_argument("--set", dest="sets", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument(
        "--check-cti",
        action="store_true",
        help="check the CTI source of the existing env file again (make homelab-reset); "
        "writes nothing, prints the secret reference only",
    )
    parser.add_argument(
        "--secrets-dir", type=Path, default=None, help="with --check-cti: the token's folder"
    )
    args = parser.parse_args(argv)
    if args.check_cti:
        return check_cti(args.env, args.secrets_dir or args.users.parent)
    out = sys.stdout
    try:
        show = shows_values(out, os.environ)
        fresh = init(args.env, args.sets, args.realm, args.users)
        fresh |= init_seeds(args.realm, args.totp)
    except ConfigError as error:
        sys.stderr.write(f"homelab-init: {error}\n")
        return 2
    values = parse_env(args.env.read_text(encoding="utf-8"))
    out.write(f"homelab-init: {args.env} (0600)\n")
    out.write(f"  web app   {values['KNOTS_PUBLIC_URL']}\n  sign-in   {values['KNOTS_AUTH_URL']}\n")
    out.write(
        f"  project   {values['KNOTS_COMPOSE_PROJECT']}, images :{values['KNOTS_IMAGE_TAG']}\n"
    )
    out.write(f"  codes     {values['KNOTS_MFA']}\n")
    upstream = values.get("KNOTS_CADDY_TRUSTED_PROXIES", "")
    out.write(f"  upstream  {upstream or 'none (Caddy believes no forwarding header)'}\n")
    out.write(f"  egress    {values.get('KNOTS_CONNECTOR_EGRESS_ALLOWLIST', '')}\n")
    ca = values.get("KNOTS_CONNECTOR_CA_FILE", "")
    out.write(f"  conn. CA  {ca or 'none (the public CAs only)'}\n")
    if values.get("KNOTS_CTI_TAXII_URL"):
        out.write(
            f"  CTI       {values['KNOTS_CTI_TAXII_URL']} collection "
            f"{values['KNOTS_CTI_READ_COLLECTION']}, instance {values['KNOTS_CTI_INSTANCE_ID']}, "
            f"token {cti_reference(values['KNOTS_CTI_INSTANCE_ID'])} from "
            f"{values['KNOTS_CTI_TOKEN_FILE']}\n"
        )
    else:
        out.write("  CTI       none (the mock world's cti-mock)\n")
    if fresh:
        write_fresh(out, fresh, show, args.env, args.users, args.totp)
    else:
        out.write("No new secrets; the existing ones are kept.\n")
    for network in overlapping_networks(values):
        sys.stderr.write(
            f"homelab-init: WARNING the Docker network {network} overlaps KNOTS_EDGE_SUBNET;"
            " change KNOTS_EDGE_SUBNET, KNOTS_EDGE_RANGE and KNOTS_PROXY_IP\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
