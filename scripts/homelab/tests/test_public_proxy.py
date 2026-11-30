"""GP-008: the homelab kit on public names behind a TLS-terminating reverse proxy.

Fresh one-time code seeds per installation (none of the realm export's published seeds),
the upstream proxy setting (``KNOTS_UPSTREAM_PROXY``) for Caddy, the API and Keycloak, and
public names (codes off stays refused for them). No value of a generated secret is ever
printed by these tests.

``init`` is scripts/homelab's, on the path through conftest.py (mypy: MYPYPATH).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import stat
import struct
from pathlib import Path

import init
import pytest
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HOMELAB = ROOT / "infra" / "homelab"
OVERLAY = HOMELAB / "docker-compose.homelab.yml"
CADDYFILE = HOMELAB / "Caddyfile"
REALM_EXPORT = ROOT / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
KEYCLOAK_README = ROOT / "infra" / "keycloak" / "README.md"
PUBLIC = ("KNOTS_HOSTNAME=knots-demo.example", "KNOTS_AUTH_HOSTNAME=knots-demo-auth.example")


@pytest.fixture
def realm(tmp_path: Path) -> Path:
    path = tmp_path / "realm.json"
    path.write_text(json.dumps({"users": [{"username": "rkeller"}, {"username": "avogel"}]}))
    return path


def run(tmp_path: Path, realm: Path, *sets: str) -> dict[str, str]:
    env, users = tmp_path / "homelab" / ".env.homelab", tmp_path / "homelab" / "secrets" / "u.txt"
    init.init(env, list(sets), realm, users)
    return init.parse_env(env.read_text())


def seeds_of(tmp_path: Path, realm: Path) -> tuple[dict[str, str], dict[str, str]]:
    path = tmp_path / "homelab" / "secrets" / "demo-totp.txt"
    fresh = init.init_seeds(realm, path)
    return init.read_users(path), fresh


def totp(key: bytes, step: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def test_every_demo_user_gets_a_private_generated_seed(tmp_path: Path, realm: Path) -> None:
    """Each seed is base32 without padding, of 25 raw characters."""
    seeds, fresh = seeds_of(tmp_path, realm)
    assert set(seeds) == {"rkeller", "avogel"}
    assert set(fresh) == {"demo code rkeller", "demo code avogel"}
    for seed in seeds.values():
        assert re.fullmatch(r"[A-Z2-7]{40}", seed)
        raw = init.seed_secret(seed)
        assert raw is not None
        assert re.fullmatch(r"[A-Za-z0-9]{25}", raw)
        assert not init.is_published_seed(seed)
    assert len(set(seeds.values())) == 2
    path = tmp_path / "homelab" / "secrets" / "demo-totp.txt"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_seeds_are_kept_and_published_ones_replaced(tmp_path: Path, realm: Path) -> None:
    first, _ = seeds_of(tmp_path, realm)
    again, fresh = seeds_of(tmp_path, realm)
    assert fresh == {}
    assert again == first
    path = tmp_path / "homelab" / "secrets" / "demo-totp.txt"
    published = base64.b32encode(b"local-dev-only-totp-rkeller").decode().rstrip("=")
    path.write_text(path.read_text().replace(first["rkeller"], published))
    replaced, fresh = seeds_of(tmp_path, realm)
    assert set(fresh) == {"demo code rkeller"}
    assert replaced["rkeller"] not in (published, first["rkeller"])
    assert replaced["avogel"] == first["avogel"]
    realm.write_text(
        json.dumps({"users": [{"username": u} for u in ("rkeller", "avogel", "pfrei")]})
    )
    more, fresh = seeds_of(tmp_path, realm)
    assert set(fresh) == {"demo code pfrei"}
    assert {k: more[k] for k in ("rkeller", "avogel")} == {
        k: replaced[k] for k in ("rkeller", "avogel")
    }


@pytest.mark.parametrize("seed", ["", "not base32!", base64.b32encode(b"short").decode()])
def test_malformed_seeds_count_as_missing(seed: str) -> None:
    assert init.is_published_seed(seed)


def test_no_published_seed_of_the_realm_export_is_ever_generated(tmp_path: Path) -> None:
    """Every user of the real realm export gets a seed whose codes differ from the
    published seed's (infra/keycloak/README.md), and the file holds none of them."""
    seeds, _ = seeds_of(tmp_path, REALM_EXPORT)
    users = init.realm_users(REALM_EXPORT)
    assert sorted(seeds) == users
    readme = KEYCLOAK_README.read_text()
    published = set(re.findall(r"`([A-Z2-7]{30,})`", readme))
    assert len(published) == len(users)
    assert not published & set(seeds.values())
    for user, seed in seeds.items():
        generated = base64.b32decode(seed)
        known = f"local-dev-only-totp-{user}".encode()
        assert generated != known
        steps = range(1000, 1010)
        assert [totp(generated, s) for s in steps] != [totp(known, s) for s in steps], user


def test_keycloak_init_replaces_the_published_seeds_without_printing_them() -> None:
    """Every OTP credential goes, then the file's seed is the only one, from stdin. It is
    never echoed: the only echo lines name counts and users."""
    script = (HOMELAB / "keycloak-homelab.sh").read_text()
    seeds = script[script.index("# 4. One-time code seeds") :]
    assert "users/$uid/credentials/$cid" in seeds
    assert '"$ctype" = otp' in seeds
    assert "--merge -f -" in seeds
    assert "/opt/homelab/secrets/demo-totp.txt" in seeds
    for line in seeds.splitlines():
        if line.strip().startswith("echo"):
            assert "secret" not in line, line
            assert "seeds[" not in line, line


def test_the_seeds_reach_keycloak_through_a_read_only_file_only() -> None:
    services = _services(OVERLAY)
    job = services["keycloak-homelab"]
    volumes = job.get("volumes")
    assert isinstance(volumes, list)
    assert "./homelab/secrets:/opt/homelab/secrets:ro" in volumes
    for name, service in services.items():
        env = service.get("environment") or {}
        assert isinstance(env, dict)
        assert not [k for k in env if "TOTP" in k or "SEED" in k], name


def test_no_upstream_proxy_by_default(tmp_path: Path, realm: Path) -> None:
    values = run(tmp_path, realm)
    assert values["KNOTS_UPSTREAM_PROXY"] == ""
    assert values["KNOTS_UPSTREAM_MODE"] == "off"
    assert values["KNOTS_CADDY_TRUSTED_PROXIES"] == ""


@pytest.mark.parametrize(
    ("setting", "trusted"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("192.0.2.10,192.0.2.11", "192.0.2.10 192.0.2.11"),
        ("192.0.2.10, 2001:db8::10", "192.0.2.10 2001:db8::10"),
        ("192.0.2.8/30", "192.0.2.8/30"),
        pytest.param(
            "10.213.77.3",
            "10.213.77.3",
            id="on the edge network, outside the containers' range",
        ),
    ],
)
def test_upstream_proxy_is_trusted_by_caddy(
    tmp_path: Path, realm: Path, setting: str, trusted: str
) -> None:
    """A second run keeps it and derives the same, and it can be switched off again:
    exactly the default."""
    values = run(tmp_path, realm, f"KNOTS_UPSTREAM_PROXY={setting}")
    assert values["KNOTS_UPSTREAM_MODE"] == "on"
    assert values["KNOTS_CADDY_TRUSTED_PROXIES"] == trusted
    again = run(tmp_path, realm)
    assert again["KNOTS_CADDY_TRUSTED_PROXIES"] == trusted
    off = run(tmp_path, realm, "KNOTS_UPSTREAM_PROXY=")
    assert (off["KNOTS_UPSTREAM_MODE"], off["KNOTS_CADDY_TRUSTED_PROXIES"]) == ("off", "")


@pytest.mark.parametrize(
    "setting",
    [
        pytest.param("proxy.example", id="a name, not an address"),
        pytest.param("192.0.2.10/24", id="host bits set"),
        pytest.param("172.16.0.0/16", id="a whole network"),
        "0.0.0.0/0",
        "::/0",
        pytest.param("127.0.0.1", id="Caddy never sees loopback"),
        pytest.param("10.213.77.1", id="Docker's gateway: every connection the host forwards"),
        pytest.param("10.213.77.2", id="Caddy itself"),
        pytest.param("10.213.77.9", id="the containers' range"),
        pytest.param("10.213.77.0/28", id="the whole edge network"),
    ],
)
def test_upstream_proxy_that_would_trust_too_much_is_refused(
    tmp_path: Path, realm: Path, setting: str
) -> None:
    with pytest.raises(init.ConfigError, match="KNOTS_UPSTREAM_PROXY"):
        run(tmp_path, realm, f"KNOTS_UPSTREAM_PROXY={setting}")


def test_the_api_and_keycloak_trust_caddy_only() -> None:
    """Caddy alone believes the upstream proxy and passes one client address on: a forged
    X-Forwarded-For can only ever reach the API or Keycloak through Caddy, which replaced
    it, so neither trusts the upstream proxy itself."""
    services = _services(OVERLAY)
    api, keycloak = services["api"]["environment"], services["keycloak"]["environment"]
    assert isinstance(api, dict)
    assert isinstance(keycloak, dict)
    assert api["VIBESOAR_TRUSTED_PROXIES"] == "${KNOTS_PROXY_IP:?run make homelab-init}"
    assert keycloak["KC_PROXY_TRUSTED_ADDRESSES"] == "${KNOTS_PROXY_IP:?run make homelab-init}"
    assert keycloak["KC_PROXY_HEADERS"] == "xforwarded"
    caddy = services["caddy"]
    env = caddy["environment"]
    assert isinstance(env, dict)
    assert env["KNOTS_UPSTREAM_MODE"] == "${KNOTS_UPSTREAM_MODE:-off}"
    assert env["KNOTS_CADDY_TRUSTED_PROXIES"] == "${KNOTS_CADDY_TRUSTED_PROXIES:-}"
    volumes = caddy["volumes"]
    assert isinstance(volumes, list)
    assert "./homelab/caddy:/etc/caddy/upstream:ro" in volumes


def _directives(path: Path) -> list[str]:
    lines = (line.strip() for line in path.read_text().splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def _snippet(text: str, name: str) -> list[str]:
    match = re.search(rf"^\({re.escape(name)}\) \{{\n(.*?)^\}}", text, re.M | re.S)
    assert match, name
    return [line.strip() for line in match.group(1).splitlines() if line.strip()]


def test_caddy_off_adds_nothing_and_on_trusts_the_proxy_strictly() -> None:
    """The API, the web app and Keycloak get exactly the address Caddy resolved, and the
    scheme and host of the request, never the chain or values the proxy passed along."""
    caddyfile = CADDYFILE.read_text()
    assert "import upstream/upstream-{$KNOTS_UPSTREAM_MODE}" in caddyfile
    assert _directives(HOMELAB / "caddy" / "upstream-off") == []
    assert _snippet(caddyfile, "forwarded-off") == []
    assert _directives(HOMELAB / "caddy" / "upstream-on") == [
        "trusted_proxies static {$KNOTS_CADDY_TRUSTED_PROXIES}",
        "trusted_proxies_strict",
    ]
    assert _snippet(caddyfile, "forwarded-on") == [
        "header_up X-Forwarded-For {client_ip}",
        "header_up X-Forwarded-Proto {scheme}",
        "header_up X-Forwarded-Host {host}",
    ]
    proxies = re.findall(
        r"reverse_proxy (\S+) \{\n\s*import forwarded-\{\$KNOTS_UPSTREAM_MODE\}", caddyfile
    )
    assert sorted(proxies) == ["api:8000", "keycloak:8080", "web:8080"]
    assert len(re.findall(r"reverse_proxy ", caddyfile)) == 3


def test_public_names_work(tmp_path: Path, realm: Path) -> None:
    values = run(tmp_path, realm, *PUBLIC, "KNOTS_UPSTREAM_PROXY=192.0.2.10")
    assert values["KNOTS_PUBLIC_URL"] == "https://knots-demo.example"
    assert values["KNOTS_AUTH_URL"] == "https://knots-demo-auth.example"
    assert values["KNOTS_MFA"] == "on"
    assert values["KNOTS_API_DEMO_PASSWORD_ONLY"] == "false"  # noqa: S105 - a switch


def test_codes_off_stays_refused_for_public_names(tmp_path: Path, realm: Path) -> None:
    """One public name is enough to refuse it; demo names keep the switch (LV-041)."""
    with pytest.raises(init.ConfigError, match="refused for public names"):
        run(tmp_path, realm, *PUBLIC, "KNOTS_MFA=off")
    with pytest.raises(init.ConfigError, match="refused for public names"):
        run(tmp_path, realm, "KNOTS_AUTH_HOSTNAME=knots-demo-auth.example", "KNOTS_MFA=off")
    values = run(tmp_path, realm, "KNOTS_MFA=off")
    assert values["KNOTS_API_DEMO_PASSWORD_ONLY"] == "true"  # noqa: S105 - a switch


@pytest.mark.parametrize(
    ("name", "demo"),
    [
        ("knots.home.arpa", True),
        ("knots.localhost", True),
        ("knots.lan", True),
        ("knots-test.lab.lan", True),
        ("knots.test", True),
        ("knots.internal", True),
        ("knots-test.example", False),
        ("home.arpa.example", False),
        ("knotshome.arpa", False),
    ],
)
def test_demo_names_match_the_api(name: str, demo: bool) -> None:
    assert init.is_demo_host(name) is demo


class _Loader(yaml.SafeLoader):
    """Compose's merge tags (!reset, !override) as plain values."""


def _tagged(loader: yaml.SafeLoader, node: yaml.Node) -> object:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    assert isinstance(node, yaml.ScalarNode)
    return loader.construct_scalar(node)


_Loader.add_constructor("!reset", _tagged)
_Loader.add_constructor("!override", _tagged)


def _services(path: Path) -> dict[str, dict[str, object]]:
    data = yaml.load(path.read_text(), Loader=_Loader)  # noqa: S506 - SafeLoader subclass
    assert isinstance(data, dict)
    services = data["services"]
    assert isinstance(services, dict)
    return services
