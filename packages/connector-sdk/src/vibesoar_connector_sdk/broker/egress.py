"""Egress only to the instance (ADR 0018 CG2, K10).

``EgressPolicy`` is the deployment's allowlist plus the denied address ranges. It is
configuration, never content: a definition cannot name a host. The transport uses it
twice (``vibesoar_connector_sdk.http``):

- the base URL's host (and the OAuth token URL's) must be on the allowlist: a listed name,
  a name below a listed ``.suffix``, or an address literal inside a listed network;
- before every connection the host is resolved once, **every** address is checked against
  the denied ranges (loopback, link-local including ``169.254.169.254``, unspecified,
  multicast, reserved, and the KNOTS service networks of the deployment) unless a listed
  network names it, and the connection is pinned to the checked address.

Environment:

- ``VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST``: comma-separated names, ``.suffix`` entries and
  CIDRs. Required unless ``VIBESOAR_ENVIRONMENT`` is set to something other than
  ``production`` (unset means production, fail closed). Without it outside production the
  demo default applies: ``mock-world``, ``localhost`` and the loopback networks.
- ``VIBESOAR_CONNECTOR_EGRESS_DENIED``: comma-separated CIDRs of the KNOTS service
  networks (the database, Keycloak, the API), denied in addition to the built-in ranges.
"""

import ipaddress
import os
import re
from collections.abc import Iterable, Mapping
from typing import Final
from urllib.parse import urlsplit

from vibesoar_connector_sdk.http import EgressDeniedError, IpAddress

ALLOWLIST_ENV: Final = "VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST"
DENIED_ENV: Final = "VIBESOAR_CONNECTOR_EGRESS_DENIED"
ENVIRONMENT_ENV: Final = "VIBESOAR_ENVIRONMENT"
PRODUCTION: Final = "production"

DEMO_HOSTS: Final = ("mock-world", "localhost")
DEMO_NETWORKS: Final = ("127.0.0.0/8", "::1/128")

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

BUILTIN_DENIED: Final[tuple[IpNetwork, ...]] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8",
    )
)
"""Denied unless a listed network names them (CG2).

In order: this network (unspecified), loopback, link-local with the cloud metadata
address 169.254.169.254, multicast, reserved and broadcast; in IPv6 unspecified,
loopback, link-local, unique local with the cloud metadata address over IPv6
(fd00:ec2::254, list it to allow it), and multicast."""

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_SUFFIX = re.compile(rf"^(?:\.{_LABEL})+$")
_NUMERIC = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")


class EgressConfigError(ValueError):
    """The allowlist or the denied networks are not usable. Names the variable and the
    entry's position, never the entry."""


def _address(raw: str) -> IpAddress | None:
    try:
        return ipaddress.ip_address(raw.strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def _effective(address: IpAddress) -> IpAddress:
    """An IPv4-mapped IPv6 address (``::ffff:127.0.0.1``) is checked as its IPv4 address."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _entries(raw: str) -> list[str]:
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


class EgressPolicy:
    """The allowlist and the denied ranges of one deployment (implements ``EgressGuard``).

    The ``denied`` networks are the deployment's own (the KNOTS service networks): no
    listed network lifts them, however broad (CN-040 security review). Only the built-in
    ranges give way to a listed network (the demo lists 127.0.0.0/8)."""

    def __init__(
        self,
        allowlist: Iterable[str],
        *,
        denied: Iterable[str] = (),
        source: str = ALLOWLIST_ENV,
    ) -> None:
        hosts: set[str] = set()
        suffixes: set[str] = set()
        networks: list[IpNetwork] = []
        for position, entry in enumerate(allowlist, start=1):
            value = entry.strip().lower()
            if "/" in value or _address(value) is not None:
                networks.append(self._network(value, source, position))
            elif _SUFFIX.fullmatch(value) and len(value.split(".")) >= 3:
                suffixes.add(value)
            elif _HOST.fullmatch(value) and not all(
                _NUMERIC.fullmatch(label) for label in value.split(".")
            ):
                hosts.add(value)
            else:
                msg = f"{source}: entry {position} is not a host name, .suffix or CIDR"
                raise EgressConfigError(msg)
        if not hosts and not suffixes and not networks:
            msg = f"{source}: the allowlist is empty"
            raise EgressConfigError(msg)
        self._hosts = frozenset(hosts)
        self._suffixes = frozenset(suffixes)
        self._networks = tuple(networks)
        self._knots = tuple(
            self._network(value.strip().lower(), DENIED_ENV, position)
            for position, value in enumerate(denied, start=1)
        )
        self._denied = BUILTIN_DENIED + self._knots

    @staticmethod
    def _network(value: str, source: str, position: int) -> IpNetwork:
        try:
            return ipaddress.ip_network(value, strict=True)
        except ValueError:
            msg = f"{source}: entry {position} is not a valid network"
            raise EgressConfigError(msg) from None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "EgressPolicy":
        """The deployment's policy. Refuses to build in production without an allowlist."""
        env = os.environ if environ is None else environ
        raw = env.get(ALLOWLIST_ENV, "").strip()
        denied = _entries(env.get(DENIED_ENV, ""))
        if raw:
            return cls(_entries(raw), denied=denied)
        environment = env.get(ENVIRONMENT_ENV, "").strip().lower() or PRODUCTION
        if environment == PRODUCTION:
            msg = f"{ALLOWLIST_ENV} is required when {ENVIRONMENT_ENV} is {PRODUCTION}"
            raise EgressConfigError(msg)
        return cls((*DEMO_HOSTS, *DEMO_NETWORKS), denied=denied, source="demo default")

    def __repr__(self) -> str:
        return (
            f"EgressPolicy(hosts={len(self._hosts)}, suffixes={len(self._suffixes)}, "
            f"networks={len(self._networks)}, denied={len(self._denied)})"
        )

    def host_allowed(self, host: str) -> bool:
        name = host.strip().lower()
        literal = _address(name)
        if literal is not None:
            checked = _effective(literal)
            return self._listed(checked) and not self._in(checked, self._knots)
        if name.endswith(".") or not _HOST.fullmatch(name):
            return False
        return name in self._hosts or any(name.endswith(s) for s in self._suffixes)

    def address_allowed(self, address: IpAddress) -> bool:
        checked = _effective(address)
        if self._in(checked, self._knots):
            return False
        if self._listed(checked):
            return True
        return not self._in(checked, self._denied)

    def _listed(self, address: IpAddress) -> bool:
        return self._in(address, self._networks)

    @staticmethod
    def _in(address: IpAddress, networks: Iterable[IpNetwork]) -> bool:
        return any(address in network for network in networks if _same(address, network))

    def check_url(self, url: str, *, service: str) -> None:
        """Raises ``EgressDeniedError`` unless the URL's host is on the allowlist."""
        host = urlsplit(url).hostname
        if host is None or not self.host_allowed(host):
            raise EgressDeniedError(service)


def _same(address: IpAddress, network: IpNetwork) -> bool:
    return address.version == network.version


__all__ = [
    "ALLOWLIST_ENV",
    "BUILTIN_DENIED",
    "DEMO_HOSTS",
    "DEMO_NETWORKS",
    "DENIED_ENV",
    "ENVIRONMENT_ENV",
    "EgressConfigError",
    "EgressPolicy",
]
