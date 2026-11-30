"""No real identifiers in the reference or its docs (LY-033): no GUIDs (subscription,
tenant, application or object ids), only documentation IP ranges, only ``.example`` names
besides the public endpoints of the platforms themselves."""

import ipaddress
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[4]
SCANNED = (REPO / "infra" / "lakehouse", REPO / "docs" / "lakehouse")

DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\w.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URL = re.compile(r"[a-z][a-z0-9+.-]*://(?:[^/@\s]+@)?([^/\s:'\"<>)`]+)", re.IGNORECASE)
HOST = re.compile(
    r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|ch|de|eu|fr|it|li|at|uk|us|ru|cn|cloud|azure|"
    r"microsoft|local|corp|internal))\b",
    re.IGNORECASE,
)
PLATFORM_HOSTS = ("azuredatabricks.net", "core.windows.net", "registry.terraform.io")
"""Public endpoints of the products themselves, never an identifier of a bank: the
Databricks account console and its private DNS zone, the ADLS Gen2 endpoint and its private
DNS zone, and where the pinned providers come from (the lock file)."""


def files() -> list[Path]:
    """Every scanned file but this one, which holds its own counter-examples."""
    found = [
        p
        for root in SCANNED
        for p in sorted(root.rglob("*"))
        if p.is_file()
        and ".terraform/" not in p.as_posix()
        and "__pycache__" not in p.parts
        and p != Path(__file__).resolve()
    ]
    assert len(found) > 20
    return found


def allowed_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host.endswith(".example") or any(
        host == h or host.endswith(f".{h}") for h in PLATFORM_HOSTS
    )


def problems(text: str) -> list[str]:
    found = [f"guid {m}" for m in GUID.findall(text)]
    for address in IPV4.findall(text):
        ip = ipaddress.ip_address(address)
        if ip != ipaddress.ip_address("0.0.0.0") and not any(ip in n for n in DOC_NETWORKS):  # noqa: S104 - compared, never bound
            found.append(f"ip {address}")
    for host in EMAIL.findall(text) + URL.findall(text):
        if "${" not in host and "<" not in host and not allowed_host(host):
            found.append(f"host {host}")
    found.extend(f"host {h}" for h in HOST.findall(text) if not allowed_host(h))
    return found


def test_the_reference_holds_no_real_identifiers() -> None:
    for path in files():
        text = path.read_text(encoding="utf-8")
        assert problems(text) == [], path.relative_to(REPO)


@pytest.mark.parametrize(
    "bad",
    [
        'subscription_id = "5f2b6c1e-3d4a-4b8c-9e0f-112233445566"',
        'address_space = ["10.20.0.0/16"]',
        'url = "https://gitlab.bank.ch/knots.git"',
        'owner = "jane.doe@example.com"',
        'host = "adb-123.azuredatabricks.net.evil.io"',
        "tenant.onmicrosoft.com",
        "srv.corp.local",
    ],
)
def test_the_checker_rejects_real_identifiers(bad: str) -> None:
    assert problems(bad)


def test_the_checker_accepts_the_fictional_ones() -> None:
    text = (
        'url = "https://gitlab.bank.example/security/knots.git"\n'
        'cidr = "198.51.100.0/26"\nroute = "0.0.0.0/0"\n'
        "privatelink.dfs.core.windows.net accounts.azuredatabricks.net\n"
        'host = "https://${azurerm_databricks_workspace.this.workspace_url}"'
    )
    assert problems(text) == []
