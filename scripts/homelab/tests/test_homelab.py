"""Unit tests of the homelab kit (LV-050): make homelab-test.

The configuration generator (secrets, derived URLs, validation, the demo users' file), the
reset tunnel's routes, and the overlay: nothing but Caddy publishes a port, every image is
the homelab's own. No value of a generated secret is ever printed by these tests.

``init`` is scripts/homelab's, on the path through conftest.py (mypy: MYPYPATH).
"""

from __future__ import annotations

import io
import json
import os
import pty
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path

import cti_secret
import init
import pytest
import tunnel
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OVERLAY = ROOT / "infra" / "homelab" / "docker-compose.homelab.yml"
BASE = ROOT / "infra" / "docker-compose.yml"


@pytest.fixture
def realm(tmp_path: Path) -> Path:
    path = tmp_path / "realm.json"
    path.write_text(json.dumps({"users": [{"username": "rkeller"}, {"username": "avogel"}]}))
    return path


def run(
    tmp_path: Path, realm: Path, *sets: str
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    env, users = tmp_path / "homelab" / ".env.homelab", tmp_path / "homelab" / "secrets" / "u.txt"
    fresh = init.init(env, list(sets), realm, users, tmp_path / "homelab" / "connector-ca")
    return init.parse_env(env.read_text()), init.read_users(users), fresh


def test_first_run_generates_every_secret_privately(tmp_path: Path, realm: Path) -> None:
    values, users, fresh = run(tmp_path, realm)
    for key in init.SECRETS:
        assert len(values[key]) >= 40, key
        assert not init.is_published(values[key]), key
    assert set(users) == {"rkeller", "avogel"}
    assert all(not init.is_published(p) and len(p) == 23 for p in users.values())
    assert set(fresh) == {*init.SECRETS, "demo user rkeller", "demo user avogel"}
    for path in (tmp_path / "homelab" / ".env.homelab", tmp_path / "homelab" / "secrets" / "u.txt"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "homelab" / "secrets").stat().st_mode) == 0o700


def test_derived_values(tmp_path: Path, realm: Path) -> None:
    values, _, _ = run(tmp_path, realm)
    assert values["KNOTS_PUBLIC_URL"] == "https://knots.home.arpa"
    assert values["KNOTS_AUTH_URL"] == "https://auth.knots.home.arpa"
    assert values["KNOTS_HTTPS_SUFFIX"] == ""
    assert json.loads(values["KNOTS_API_MFA_AMR_VALUES"]) == ["otp", "mfa", "hwk", "swk"]
    assert values["VIBESOAR_DATABASE_URL"].startswith("postgresql://vibesoar:")
    assert values["VIBESOAR_DATABASE_URL"].endswith("@127.0.0.1:55432/vibesoar")


def test_other_https_port_and_names(tmp_path: Path, realm: Path) -> None:
    values, _, _ = run(
        tmp_path,
        realm,
        "KNOTS_HOSTNAME=knots.localhost",
        "KNOTS_AUTH_HOSTNAME=auth.knots.localhost",
        "KNOTS_HTTPS_PORT=8443",
    )
    assert values["KNOTS_PUBLIC_URL"] == "https://knots.localhost:8443"
    assert values["KNOTS_AUTH_URL"] == "https://auth.knots.localhost:8443"
    assert values["KNOTS_HTTPS_SUFFIX"] == ":8443"


def test_second_run_keeps_secrets_and_settings(tmp_path: Path, realm: Path) -> None:
    first, users, _ = run(tmp_path, realm, "KNOTS_HOSTNAME=demo.home.arpa")
    second, users_again, fresh = run(tmp_path, realm)
    assert fresh == {}
    assert {k: second[k] for k in init.SECRETS} == {k: first[k] for k in init.SECRETS}
    assert second["KNOTS_HOSTNAME"] == "demo.home.arpa"
    assert users_again == users


def test_published_values_are_replaced(tmp_path: Path, realm: Path) -> None:
    env = tmp_path / "homelab" / ".env.homelab"
    run(tmp_path, realm)
    env.write_text(
        env.read_text().replace(
            "VIBESOAR_APP_DB_PASSWORD=", "VIBESOAR_APP_DB_PASSWORD=local-dev-only#", 1
        )
    )
    values, _, fresh = run(tmp_path, realm)
    assert set(fresh) == {"VIBESOAR_APP_DB_PASSWORD"}
    assert not init.is_published(values["VIBESOAR_APP_DB_PASSWORD"])


def test_an_env_file_from_before_the_worker_login_gets_its_password(
    tmp_path: Path, realm: Path
) -> None:
    """FT-081, the upgrade step: ``make homelab-init`` on an env file without
    ``VIBESOAR_WORKER_DB_PASSWORD`` generates that one secret and keeps every other."""
    env = tmp_path / "homelab" / ".env.homelab"
    first, _, _ = run(tmp_path, realm)
    env.write_text(
        "".join(
            line
            for line in env.read_text().splitlines(keepends=True)
            if not line.startswith("VIBESOAR_WORKER_DB_PASSWORD=")
        )
    )
    values, _, fresh = run(tmp_path, realm)
    assert set(fresh) == {"VIBESOAR_WORKER_DB_PASSWORD"}
    assert not init.is_published(values["VIBESOAR_WORKER_DB_PASSWORD"])
    assert values["VIBESOAR_WORKER_DB_PASSWORD"] != values["VIBESOAR_APP_DB_PASSWORD"]
    kept = set(init.SECRETS) - {"VIBESOAR_WORKER_DB_PASSWORD"}
    assert {k: values[k] for k in kept} == {k: first[k] for k in kept}


def test_new_realm_user_gets_a_password(tmp_path: Path, realm: Path) -> None:
    _, users, _ = run(tmp_path, realm)
    realm.write_text(
        json.dumps(
            {"users": [{"username": "rkeller"}, {"username": "avogel"}, {"username": "pfrei"}]}
        )
    )
    _, more, fresh = run(tmp_path, realm)
    assert set(fresh) == {"demo user pfrei"}
    assert {k: more[k] for k in users} == users


def test_mfa_off_uses_the_demo_password_only_switch(tmp_path: Path, realm: Path) -> None:
    """A password never counts as a second factor (LV-041); the API's demo switch (with its
    acknowledgement) accepts the password-only sign-in instead, and says so."""
    values, _, _ = run(tmp_path, realm, "KNOTS_MFA=off")
    assert "pwd" not in json.loads(values["KNOTS_API_MFA_AMR_VALUES"])
    assert values["KNOTS_API_DEMO_PASSWORD_ONLY"] == "true"  # noqa: S105 - a switch
    assert values["KNOTS_API_DEMO_PASSWORD_ONLY_ACK"] == init.DEMO_PASSWORD_ONLY_ACK
    values, _, _ = run(tmp_path, realm, "KNOTS_MFA=on")
    assert "pwd" not in json.loads(values["KNOTS_API_MFA_AMR_VALUES"])
    assert values["KNOTS_API_DEMO_PASSWORD_ONLY"] == "false"  # noqa: S105 - a switch
    assert not values["KNOTS_API_DEMO_PASSWORD_ONLY_ACK"]


@pytest.mark.parametrize(
    "setting",
    [
        "KNOTS_COMPOSE_PROJECT=vibesoar",
        "KNOTS_COMPOSE_PROJECT=knots",
        "KNOTS_AUTH_HOSTNAME=knots.home.arpa",
        "KNOTS_HOSTNAME=localhost",
        pytest.param("KNOTS_PROXY_IP=10.213.77.9", id="inside the dynamic range"),
        pytest.param("KNOTS_PROXY_IP=10.213.77.1", id="the gateway"),
        pytest.param("KNOTS_PROXY_IP=10.9.9.9", id="outside the subnet"),
        "KNOTS_TLS=/tmp/cert.pem /tmp/key.pem",
        "KNOTS_MFA=maybe",
        "KNOTS_HTTPS_PORT=80",
        "KNOTS_IMAGE_TAG=bad tag",
    ],
)
def test_invalid_settings_are_refused(tmp_path: Path, realm: Path, setting: str) -> None:
    with pytest.raises(init.ConfigError):
        run(tmp_path, realm, setting)


def test_own_certificate_setting_is_quoted_and_read_back(tmp_path: Path, realm: Path) -> None:
    tls = "/etc/caddy/certs/fullchain.pem /etc/caddy/certs/privkey.pem"
    values, _, _ = run(tmp_path, realm, f"KNOTS_TLS={tls}")
    assert values["KNOTS_TLS"] == tls
    text = (tmp_path / "homelab" / ".env.homelab").read_text()
    assert f"KNOTS_TLS='{tls}'" in text
    assert "KNOTS_API_MFA_AMR_VALUES='[" in text


def test_tunnel_routes() -> None:
    assert tunnel.routes("15432=postgres:5432, 18010=mock-world:8010") == [
        (15432, "postgres", 5432),
        (18010, "mock-world", 8010),
    ]
    with pytest.raises(ValueError, match="bad route"):
        tunnel.routes("x=postgres")


class _Loader(yaml.SafeLoader):
    """Compose's merge tags (!reset, !override) as plain values."""


def _tagged(loader: yaml.SafeLoader, node: yaml.Node) -> object:
    if isinstance(node, yaml.SequenceNode):
        return {"tag": node.tag, "value": loader.construct_sequence(node)}
    if isinstance(node, yaml.MappingNode):
        return {"tag": node.tag, "value": loader.construct_mapping(node)}
    assert isinstance(node, yaml.ScalarNode)
    return {"tag": node.tag, "value": loader.construct_scalar(node)}


_Loader.add_constructor("!reset", _tagged)
_Loader.add_constructor("!override", _tagged)


def _services(path: Path) -> dict[str, dict[str, object]]:
    data = yaml.load(path.read_text(), Loader=_Loader)  # noqa: S506 - SafeLoader subclass
    assert isinstance(data, dict)
    services = data["services"]
    assert isinstance(services, dict)
    return services


def test_only_caddy_publishes_ports() -> None:
    base, overlay = _services(BASE), _services(OVERLAY)
    for name, service in base.items():
        if "ports" in service:
            assert overlay[name].get("ports") == {"tag": "!reset", "value": []}, name
    published = sorted(n for n, s in overlay.items() if isinstance(s.get("ports"), list))
    assert published == ["caddy", "reset-tunnel"]
    tunnel_service = overlay["reset-tunnel"]
    assert tunnel_service.get("profiles") == ["reset"]
    ports = tunnel_service.get("ports")
    assert isinstance(ports, list)
    assert all(str(p).startswith("127.0.0.1:") for p in ports)


def test_a_homelab_never_takes_the_local_stacks_project() -> None:
    projects = (ROOT / "scripts" / "knots_move" / "projects.sh").read_text(encoding="utf-8")
    names = dict(re.findall(r"^(KNOTS_(?:LEGACY_)?PROJECT)=([a-z0-9_-]+)$", projects, re.MULTILINE))
    refused = f"    '' | {names['KNOTS_PROJECT']} | {names['KNOTS_LEGACY_PROJECT']}) die "
    assert refused in (ROOT / "scripts" / "homelab" / "lib.sh").read_text(encoding="utf-8")
    assert frozenset(names.values()) == init.FORBIDDEN_PROJECTS


def test_every_backend_service_uses_the_homelab_image() -> None:
    base, overlay = _services(BASE), _services(OVERLAY)
    built_locally = [
        name for name, service in base.items() if str(service.get("image", "")).startswith("knots-")
    ]
    assert {"migrate", "api", "worker", "web"} <= set(built_locally)
    for name in built_locally:
        assert name in overlay, f"{name}: the overlay gives it no homelab image"
        homelab_image = str(overlay[name].get("image", ""))
        assert homelab_image.startswith("knots-"), name
        assert ":dev" not in homelab_image, name


def test_api_runs_in_production_behind_the_proxy() -> None:
    api = _services(OVERLAY)["api"]
    env = api.get("environment")
    assert isinstance(env, dict)
    assert env["VIBESOAR_ENVIRONMENT"] == "production"
    assert env["VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA"] == "false"
    assert "KNOTS_PROXY_IP" in str(env["VIBESOAR_TRUSTED_PROXIES"])


def test_the_demo_scans_documents_with_the_mock_scanner() -> None:
    """ADR 0023 A5: the API and the worker of the demo and the homelab both run the mock
    scanner (the API refuses documents without one; the worker scans them). The homelab
    overlay keeps the base value and does not override it."""
    base, overlay = _services(BASE), _services(OVERLAY)
    for name in ("api", "worker"):
        env = base[name].get("environment")
        assert isinstance(env, dict), name
        assert env["VIBESOAR_ATTACHMENT_SCANNER"] == "${VIBESOAR_ATTACHMENT_SCANNER:-mock}", name
        homelab = overlay[name].get("environment")
        assert isinstance(homelab, dict), name
        assert "VIBESOAR_ATTACHMENT_SCANNER" not in homelab, name


def test_the_worker_connects_with_its_own_generated_login() -> None:
    """FT-081: the worker is the registered system writer (``vibesoar_worker``); the
    homelab needs its generated password and never takes the base file's default."""
    base, overlay = _services(BASE), _services(OVERLAY)
    required = "${VIBESOAR_WORKER_DB_PASSWORD:?run make homelab-init}"
    worker = overlay["worker"].get("environment")
    assert isinstance(worker, dict)
    assert worker["VIBESOAR_DATABASE_URL"] == (
        f"postgresql://vibesoar_worker:{required}@postgres:5432/vibesoar"
    )
    roles = overlay["db-roles"].get("environment")
    assert isinstance(roles, dict)
    assert roles["VIBESOAR_WORKER_DB_PASSWORD"] == required
    for name in ("api", "activity-consumer", "identity-reconciler"):
        env = base[name].get("environment")
        assert isinstance(env, dict), name
        assert "vibesoar_app:" in str(env["VIBESOAR_DATABASE_URL"]), name
        homelab = overlay[name].get("environment")
        assert isinstance(homelab, dict), name
        assert "VIBESOAR_DATABASE_URL" not in homelab, name


def _kit(tmp_path: Path, editor: str) -> list[str]:
    """``compose config`` through lib.sh with a fake docker: its arguments, then the
    editor's image name."""
    env_file = tmp_path / ".env.homelab"
    env_file.write_text(
        "KNOTS_PUBLIC_URL=https://knots.home.arpa\nKNOTS_COMPOSE_PROJECT=knots-homelab\n"
        f"KNOTS_IMAGE_TAG=t1\nKNOTS_EDITOR={editor}\n"
    )
    script = (
        f". {ROOT / 'scripts' / 'homelab' / 'lib.sh'}; load_env; "
        'docker() { echo "$*"; }; compose config; echo "$KNOTS_EDITOR_IMAGE"'
    )
    done = subprocess.run(  # noqa: S603 - bash with a fixed script
        ["/bin/bash", "-c", script],
        env={"PATH": "/usr/bin:/bin", "KNOTS_ENV_FILE": str(env_file)},
        capture_output=True,
        text=True,
        check=False,
    )
    return [done.stdout, done.stderr, str(done.returncode)]


def test_the_editor_is_a_profile_of_the_kit(tmp_path: Path) -> None:
    """NB-073: KNOTS_EDITOR=on adds the profile "editor"; the image is the kit's own."""
    out, _, code = _kit(tmp_path, "on")
    assert code == "0"
    args, image = out.strip().splitlines()
    assert "--profile full --profile editor config" in args
    assert image == "knots-editor:t1"
    out, _, code = _kit(tmp_path, "off")
    assert code == "0"
    assert "--profile editor" not in out
    _, err, code = _kit(tmp_path, "maybe")
    assert code != "0"
    assert "KNOTS_EDITOR must be on or off" in err


def test_the_editor_setting_is_on_or_off(tmp_path: Path, realm: Path) -> None:
    """KNOTS_EDITOR: off by default (the example), on with --set, refused otherwise."""
    values, _, _ = run(tmp_path, realm)
    assert values["KNOTS_EDITOR"] == "off"
    with pytest.raises(init.ConfigError, match="KNOTS_EDITOR"):
        run(tmp_path, realm, "KNOTS_EDITOR=maybe")
    values, _, _ = run(tmp_path, realm, "KNOTS_EDITOR=on")
    assert values["KNOTS_EDITOR"] == "on"


def test_the_homelab_keeps_the_editor_off_its_networks() -> None:
    """The overlay leaves the editor as the base defines it: no port, its internal network
    only, never pulled (the kit builds knots-editor:<tag>, build.sh)."""
    base, overlay = _services(BASE), _services(OVERLAY)
    assert "editor" not in overlay
    editor = base["editor"]
    assert editor.get("networks") == ["editor"]
    assert "ports" not in editor
    assert editor.get("pull_policy") == "never"
    assert editor.get("image") == "${KNOTS_EDITOR_IMAGE:-knots-editor:dev}"


PRODUCT = "cti.knots-test.example"
CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
"""Shaped like a PEM certificate: init checks the shape; the processes check the rest."""
EXTRA = {
    "denied": ROOT / "infra" / "homelab" / "docker-compose.homelab-egress-denied.yml",
    "ca": ROOT / "infra" / "homelab" / "docker-compose.homelab-connector-ca.yml",
    "host": ROOT / "infra" / "homelab" / "docker-compose.homelab-connector-host.yml",
}


def _ca_dir(tmp_path: Path) -> Path:
    return tmp_path / "homelab" / "connector-ca"


def _place_ca(tmp_path: Path, name: str = "knots-test-ca.pem", text: str = CA_PEM) -> Path:
    path = _ca_dir(tmp_path) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o644)
    return path


def test_the_connector_defaults_change_nothing(tmp_path: Path, realm: Path) -> None:
    """The denied networks default to the runbook's production rule (CN-R4): the KNOTS
    service network of the edge."""
    values, _, _ = run(tmp_path, realm)
    assert values["KNOTS_CONNECTOR_EGRESS_ALLOWLIST"] == "mock-world"
    assert values["KNOTS_CONNECTOR_CA_FILE"] == ""
    assert values["KNOTS_CONNECTOR_HOST"] == ""
    assert values["KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS"] == "10.213.77.0/28"
    ca_dir = _ca_dir(tmp_path)
    assert stat.S_IMODE(ca_dir.stat().st_mode) == 0o755


def test_an_internal_product_is_carried_into_the_env_file(tmp_path: Path, realm: Path) -> None:
    """The settings reach the env file, and a second run keeps them."""
    _place_ca(tmp_path)
    values, _, _ = run(
        tmp_path,
        realm,
        f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,{PRODUCT}",
        "KNOTS_CONNECTOR_EGRESS_DENIED=192.0.2.0/28,2001:db8::/64",
        "KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem",
        f"KNOTS_CONNECTOR_HOST={PRODUCT}=198.51.100.20",
    )
    assert values["KNOTS_CONNECTOR_EGRESS_ALLOWLIST"] == f"mock-world,{PRODUCT}"
    assert values["KNOTS_CONNECTOR_CA_FILE"] == "knots-test-ca.pem"
    assert values["KNOTS_CONNECTOR_HOST"] == f"{PRODUCT}=198.51.100.20"
    assert values["KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS"] == (
        "10.213.77.0/28,192.0.2.0/28,2001:db8::/64"
    )
    again, _, _ = run(tmp_path, realm)
    assert again["KNOTS_CONNECTOR_EGRESS_ALLOWLIST"] == f"mock-world,{PRODUCT}"
    assert again["KNOTS_CONNECTOR_CA_FILE"] == "knots-test-ca.pem"


@pytest.mark.parametrize(
    "setting",
    [
        pytest.param(
            "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,postgres", id="another compose service"
        ),
        pytest.param("KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,192.0.2.10", id="an address"),
        pytest.param("KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,192.0.2.0/24", id="a network"),
        pytest.param(
            "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,.knots-test.example", id="a suffix"
        ),
        pytest.param(
            "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,*.knots-test.example", id="a wildcard"
        ),
        pytest.param(
            "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,knots.home.arpa", id="KNOTS itself"
        ),
        "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,CTI.knots-test.example",
        pytest.param("KNOTS_CONNECTOR_EGRESS_DENIED=192.0.2.1/24", id="not the network address"),
        "KNOTS_CONNECTOR_EGRESS_DENIED=lan",
        pytest.param("KNOTS_CONNECTOR_CA_FILE=../secrets/demo-users.txt", id="a path"),
        "KNOTS_CONNECTOR_CA_FILE=/etc/ssl/certs/ca.pem",
        "KNOTS_CONNECTOR_CA_FILE=missing.pem",
        pytest.param(
            "KNOTS_CONNECTOR_HOST=cti.knots-test.example=198.51.100.20", id="not on the allowlist"
        ),
    ],
)
def test_invalid_connector_settings_are_refused(tmp_path: Path, realm: Path, setting: str) -> None:
    with pytest.raises(init.ConfigError, match="KNOTS_CONNECTOR_"):
        run(tmp_path, realm, setting)


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "10.213.77.5", "192.0.2.9", "x"],  # noqa: S104 - refused addresses
)
def test_the_host_entry_needs_a_product_address(tmp_path: Path, realm: Path, address: str) -> None:
    """Never loopback, link-local (the metadata service), multicast, the edge network or a
    denied network; one exact name, on the allowlist."""
    with pytest.raises(init.ConfigError, match="KNOTS_CONNECTOR_HOST"):
        run(
            tmp_path,
            realm,
            f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,{PRODUCT}",
            "KNOTS_CONNECTOR_EGRESS_DENIED=192.0.2.0/28",
            f"KNOTS_CONNECTOR_HOST={PRODUCT}={address}",
        )


def test_the_host_entry_never_redirects_the_mock_world(tmp_path: Path, realm: Path) -> None:
    with pytest.raises(init.ConfigError, match="KNOTS_CONNECTOR_HOST"):
        run(
            tmp_path,
            realm,
            f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,{PRODUCT}",
            "KNOTS_CONNECTOR_HOST=mock-world=198.51.100.20",
        )


def test_the_ca_file_is_checked_before_it_is_mounted(tmp_path: Path, realm: Path) -> None:
    setting = "KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem"
    path = _place_ca(tmp_path, text=CA_PEM + "-----BEGIN PRIVATE KEY-----\nAA\n")
    with pytest.raises(init.ConfigError, match="private key"):
        run(tmp_path, realm, setting)
    path.write_text("not a certificate\n")
    with pytest.raises(init.ConfigError, match="no PEM certificate"):
        run(tmp_path, realm, setting)
    path.write_text(CA_PEM)
    path.chmod(0o600)
    with pytest.raises(init.ConfigError, match="readable by the containers' user"):
        run(tmp_path, realm, setting)
    path.unlink()
    target = tmp_path / "elsewhere.pem"
    target.write_text(CA_PEM)
    target.chmod(0o644)
    path.symlink_to(target)
    with pytest.raises(init.ConfigError, match="regular file"):
        run(tmp_path, realm, setting)


_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}")
"""Compose's interpolation, so the configuration of the two services that call products is
rendered over the files lib.sh passes, without Docker."""


def _interpolate(value: object, env: dict[str, str]) -> object:
    if isinstance(value, str):

        def one(match: re.Match[str]) -> str:
            name, op, arg = match.group(1), match.group(2), match.group(3) or ""
            found = env.get(name)
            empty = found is None or (found == "" and op is not None and op.startswith(":"))
            if op in (":-", "-"):
                return arg if empty else str(found)
            if op in (":?", "?"):
                if empty:
                    raise KeyError(f"{name}: {arg}")
                return str(found)
            return found or ""

        return _VARIABLE.sub(one, value)
    if isinstance(value, list):
        return [_interpolate(item, env) for item in value]
    if isinstance(value, dict):
        return {key: _interpolate(item, env) for key, item in value.items()}
    return value


def _rendered(
    files: list[Path], env: dict[str, str], texts: dict[Path, str] | None = None
) -> dict[str, dict[str, object]]:
    """The api and worker services of the homelab files (the base file left out): the
    environment merged by key, ``volumes`` and ``extra_hosts`` appended, as compose does."""
    out: dict[str, dict[str, object]] = {"api": {}, "worker": {}}
    for path in files:
        text = (texts or {}).get(path, path.read_text())
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 - SafeLoader subclass
        assert isinstance(data, dict)
        services = data["services"]
        assert isinstance(services, dict)
        for name, merged in out.items():
            service = _interpolate(services.get(name, {}), env)
            assert isinstance(service, dict)
            for key, value in service.items():
                if isinstance(value, dict) and key == "environment":
                    current = merged.setdefault(key, {})
                    assert isinstance(current, dict)
                    current.update(value)
                elif isinstance(value, list) and key in ("volumes", "extra_hosts"):
                    current_list = merged.setdefault(key, [])
                    assert isinstance(current_list, list)
                    current_list.extend(value)
                else:
                    merged[key] = value
    return out


def _env_file(tmp_path: Path, extra: str = "") -> Path:
    path = tmp_path / ".env.homelab"
    path.write_text(
        "KNOTS_PUBLIC_URL=https://knots.home.arpa\nKNOTS_AUTH_URL=https://auth.knots.home.arpa\n"
        "KNOTS_COMPOSE_PROJECT=knots-homelab\nKNOTS_IMAGE_TAG=t1\nKNOTS_PROXY_IP=10.213.77.2\n"
        "KNOTS_API_MFA_AMR_VALUES=[]\nVIBESOAR_KEYCLOAK_ADMIN_PASSWORD=x\n"
        "VIBESOAR_WORKER_DB_PASSWORD=x\nKNOTS_HOSTNAME=knots.home.arpa\n"
        "KNOTS_AUTH_HOSTNAME=auth.knots.home.arpa\nKNOTS_RESET_WORLD_PORT=58010\n" + extra
    )
    return path


def _lib(tmp_path: Path, env_file: Path) -> tuple[list[Path], str, dict[str, str]]:
    """The compose files lib.sh passes (fake docker), the reset's overlay list and the
    environment it loaded."""
    script = (
        f". {ROOT / 'scripts' / 'homelab' / 'lib.sh'}; load_env; "
        'docker() { echo "$*"; }; compose config; export_reset_env; '
        'echo "$DEMO_COMPOSE_OVERLAY"; env -0'
    )
    done = subprocess.run(  # noqa: S603 - bash with a fixed script
        ["/bin/bash", "-c", script],
        env={"PATH": "/usr/bin:/bin", "KNOTS_ENV_FILE": str(env_file)},
        capture_output=True,
        text=True,
        check=True,
    )
    args, overlays, environment = done.stdout.split("\n", 2)
    words = args.split()
    files = [ROOT / words[i + 1] for i, word in enumerate(words) if word == "-f"]
    loaded = dict(item.split("=", 1) for item in environment.split("\0") if "=" in item)
    return files, overlays, loaded


def test_without_the_new_settings_the_project_is_rendered_as_before(tmp_path: Path) -> None:
    """An env file of today (no KNOTS_CONNECTOR_*): the same two files as before, and the
    overlay renders exactly what the literal ``mock-world`` rendered. The defaults of a fresh
    make homelab-init render the same allowlist."""
    files, overlays, env = _lib(tmp_path, _env_file(tmp_path))
    assert files == [BASE, OVERLAY]
    assert overlays == "infra/homelab/docker-compose.homelab.yml"
    today = OVERLAY.read_text().replace(
        "${KNOTS_CONNECTOR_EGRESS_ALLOWLIST:-mock-world}", "mock-world"
    )
    assert today.count("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST: mock-world") == 2
    assert _rendered([OVERLAY], env) == _rendered([OVERLAY], env, {OVERLAY: today})
    for name, service in _rendered([OVERLAY], env).items():
        environment = service["environment"]
        assert isinstance(environment, dict)
        assert environment["VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST"] == "mock-world", name
        assert "VIBESOAR_CONNECTOR_CA_FILE" not in environment, name
        assert "VIBESOAR_CONNECTOR_EGRESS_DENIED" not in environment, name
        assert "extra_hosts" not in service, name
        assert "volumes" not in service, name
    files, _, env = _lib(tmp_path, _env_file(tmp_path, "KNOTS_CONNECTOR_EGRESS_ALLOWLIST=\n"))
    assert files == [BASE, OVERLAY]
    environment = _rendered(files[1:], env)["worker"]["environment"]
    assert isinstance(environment, dict)
    assert environment["VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST"] == "mock-world"


def test_with_the_settings_the_allowlist_ca_mount_and_host_are_rendered(tmp_path: Path) -> None:
    """Each overlay comes only with its own setting."""
    extra = (
        f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,{PRODUCT}\n"
        "KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS=10.213.77.0/28,192.0.2.0/28\n"
        "KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem\n"
        f"KNOTS_CONNECTOR_HOST={PRODUCT}=198.51.100.20\n"
    )
    files, overlays, env = _lib(tmp_path, _env_file(tmp_path, extra))
    assert files == [BASE, OVERLAY, EXTRA["denied"], EXTRA["ca"], EXTRA["host"]]
    assert overlays.split(":") == [str(p.relative_to(ROOT)) for p in files[1:]]
    for name, service in _rendered(files[1:], env).items():
        environment = service["environment"]
        assert isinstance(environment, dict)
        assert environment["VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST"] == f"mock-world,{PRODUCT}"
        assert environment["VIBESOAR_CONNECTOR_EGRESS_DENIED"] == "10.213.77.0/28,192.0.2.0/28"
        assert environment["VIBESOAR_CONNECTOR_CA_FILE"] == (
            "/run/knots/connector-ca/knots-test-ca.pem"
        ), name
        assert service["volumes"] == ["./homelab/connector-ca:/run/knots/connector-ca:ro"], name
        assert service["extra_hosts"] == [f"{PRODUCT}=198.51.100.20"], name
    files, _, _ = _lib(tmp_path, _env_file(tmp_path, "KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem\n"))
    assert files == [BASE, OVERLAY, EXTRA["ca"]]


def test_the_connector_overlays_touch_only_the_api_and_the_worker() -> None:
    """Never a port, a network or a wildcard."""
    for path in EXTRA.values():
        data = yaml.load(path.read_text(), Loader=_Loader)  # noqa: S506 - SafeLoader subclass
        assert isinstance(data, dict)
        assert set(data) == {"services"}, path.name
        assert set(data["services"]) == {"api", "worker"}, path.name
        for service in data["services"].values():
            assert "ports" not in service, path.name
            assert "networks" not in service, path.name
        assert "*" not in path.read_text(), path.name


def test_the_ca_directory_is_git_ignored() -> None:
    ignored = (ROOT / "infra" / "homelab" / ".gitignore").read_text().split()
    assert "connector-ca/" in ignored


CTI_URL = f"https://{PRODUCT}:9443/taxii2/root/"
CTI_COLLECTION = "11111111-2222-4333-8444-555555555555"
CTI_INSTANCE = "cti-opencti"
CTI_TOKEN_NAME = "cti-opencti.token"  # noqa: S105 - a file name, no secret
CTI_SETTINGS = (
    f"KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,{PRODUCT}",
    f"KNOTS_CTI_TAXII_URL={CTI_URL}",
    f"KNOTS_CTI_READ_COLLECTION={CTI_COLLECTION}",
    f"KNOTS_CTI_INSTANCE_ID={CTI_INSTANCE}",
    f"KNOTS_CTI_TOKEN_FILE={CTI_TOKEN_NAME}",
)


def _token() -> str:
    """A dummy token made in the test, never a real one."""
    return "dummy-" + secrets.token_urlsafe(24)


def _place_token(
    tmp_path: Path, text: str | bytes, mode: int = 0o600, name: str = CTI_TOKEN_NAME
) -> Path:
    path = tmp_path / "homelab" / "secrets" / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    path.chmod(mode)
    return path


def _cti(*overrides: str) -> list[str]:
    keys = {item.partition("=")[0] for item in overrides}
    return [s for s in CTI_SETTINGS if s.partition("=")[0] not in keys] + list(overrides)


def test_the_cti_defaults_change_nothing(tmp_path: Path, realm: Path) -> None:
    values, _, _ = run(tmp_path, realm)
    for key in init.CTI_KEYS:
        assert values[key] == "", key
    assert init.cti_source(values, tmp_path) == {}


def test_a_cti_source_is_checked_and_carried(
    tmp_path: Path, realm: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = _token()
    _place_token(tmp_path, token + "\n")
    values, _, _ = run(tmp_path, realm, *_cti())
    assert values["KNOTS_CTI_TAXII_URL"] == CTI_URL
    assert values["KNOTS_CTI_READ_COLLECTION"] == CTI_COLLECTION
    assert values["KNOTS_CTI_INSTANCE_ID"] == CTI_INSTANCE
    assert values["KNOTS_CTI_TOKEN_FILE"] == CTI_TOKEN_NAME
    env = tmp_path / "homelab" / ".env.homelab"
    assert token not in env.read_text()
    secrets_dir = tmp_path / "homelab" / "secrets"
    assert init.check_cti(env, secrets_dir) == 0
    argv = ["--env", str(env), "--realm", str(realm), "--users", str(secrets_dir / "u.txt")]
    assert init.main([*argv, "--totp", str(secrets_dir / "t.txt")]) == 0
    out = capsys.readouterr()
    assert token not in out.out + out.err
    assert f"taxii-cti/{CTI_INSTANCE}/api-token" in out.out
    assert init.cti_reference(CTI_INSTANCE) == "taxii-cti/cti-opencti/api-token"


@pytest.mark.parametrize("missing", init.CTI_KEYS)
def test_a_partial_cti_source_is_refused(tmp_path: Path, realm: Path, missing: str) -> None:
    _place_token(tmp_path, _token())
    with pytest.raises(init.ConfigError, match=f"all four.*missing: {missing}"):
        run(tmp_path, realm, *_cti(f"{missing}="))


def test_a_host_not_on_the_allowlist_is_refused(tmp_path: Path, realm: Path) -> None:
    _place_token(tmp_path, _token())
    with pytest.raises(init.ConfigError, match="KNOTS_CTI_TAXII_URL: its host name"):
        run(tmp_path, realm, *_cti("KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world"))
    with pytest.raises(init.ConfigError, match="KNOTS_CTI_TAXII_URL: its host name"):
        run(tmp_path, realm, *_cti("KNOTS_CTI_TAXII_URL=https://other.knots-test.example:1/r/"))


@pytest.mark.parametrize(
    "url",
    [
        pytest.param(f"http://{PRODUCT}:9443/taxii2/root/", id="not TLS"),
        pytest.param(f"https://{PRODUCT}/taxii2/root/", id="no port"),
        pytest.param(f"https://{PRODUCT}:9443/", id="no API root"),
        pytest.param(f"https://{PRODUCT}:9443/taxii2/root", id="no closing slash"),
        pytest.param(f"https://{PRODUCT}:9443/taxii2/root/?a=b", id="a query"),
        pytest.param(f"https://reader@{PRODUCT}:9443/taxii2/root/", id="credentials"),
        pytest.param(f"https://{PRODUCT}:9443/taxii2/../root/", id="a dot segment"),
        pytest.param(f"https://{PRODUCT}:0/taxii2/root/", id="no port number"),
        pytest.param("https://192.0.2.10:9443/taxii2/root/", id="an address"),
    ],
)
def test_a_url_that_is_not_an_api_root_is_refused(tmp_path: Path, realm: Path, url: str) -> None:
    _place_token(tmp_path, _token())
    with pytest.raises(init.ConfigError, match="KNOTS_CTI_TAXII_URL"):
        run(tmp_path, realm, *_cti(f"KNOTS_CTI_TAXII_URL={url}"))


@pytest.mark.parametrize("collection", ["a/b", "..", ".", "a b", "a,b", "a%2Fb", "x" * 129])
def test_a_collection_id_that_is_not_one_plain_segment_is_refused(
    tmp_path: Path, realm: Path, collection: str
) -> None:
    _place_token(tmp_path, _token())
    with pytest.raises(init.ConfigError, match="KNOTS_CTI_READ_COLLECTION"):
        run(tmp_path, realm, *_cti(f"KNOTS_CTI_READ_COLLECTION={collection}"))


@pytest.mark.parametrize(
    "instance", ["cti-mock", "taxii-cti", "fortigate", "mock-world", "audit", "CTI", "ab", "a--b"]
)
def test_the_mock_instance_id_and_other_names_are_refused(
    tmp_path: Path, realm: Path, instance: str
) -> None:
    _place_token(tmp_path, _token())
    with pytest.raises(init.ConfigError, match="KNOTS_CTI_INSTANCE_ID"):
        run(tmp_path, realm, *_cti(f"KNOTS_CTI_INSTANCE_ID={instance}"))


@pytest.mark.parametrize(
    ("mode", "code"), [(0o644, "readable_by_others"), (0o640, "readable_by_others")]
)
def test_a_token_file_others_can_read_is_refused(
    tmp_path: Path, realm: Path, mode: int, code: str
) -> None:
    _place_token(tmp_path, _token(), mode)
    with pytest.raises(init.ConfigError, match=f"refused: cti_token_{code}"):
        run(tmp_path, realm, *_cti())


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (b"", "empty"),
        (b"\n", "empty"),
        (b"   \n", "empty"),
        (b"dummy-one\ndummy-two\n", "multiline"),
        (b"dummy-one\n\n", "multiline"),
        (b"dummy one\n", "whitespace"),
        (b"dummy-one\r\n", "whitespace"),
        (b"\tdummy-one", "whitespace"),
        (b"TOKEN=dummy-one\n", "invalid"),
        (b"dummy-\xc3\xa9\n", "invalid"),
        (b"x" * 5000, "too_large"),
    ],
)
def test_each_malformed_token_file_has_its_reason_code(
    tmp_path: Path, realm: Path, content: bytes, code: str
) -> None:
    _place_token(tmp_path, content)
    with pytest.raises(init.ConfigError, match=f"refused: cti_token_{code} ") as caught:
        run(tmp_path, realm, *_cti())
    assert "dummy" not in str(caught.value)


def test_a_bare_token_with_or_without_its_newline_is_taken(tmp_path: Path) -> None:
    for content in (b"dummy-one", b"dummy-one\n", b"ZHVtbXk=\n"):
        path = _place_token(tmp_path, content)
        assert init.cti_token(path) == content.decode().rstrip("\n")


def test_a_token_file_that_is_missing_or_a_link_is_refused(tmp_path: Path, realm: Path) -> None:
    with pytest.raises(init.ConfigError, match="refused: cti_token_missing"):
        run(tmp_path, realm, *_cti())
    target = tmp_path / "elsewhere.token"
    target.write_text(_token())
    target.chmod(0o600)
    link = tmp_path / "homelab" / "secrets" / CTI_TOKEN_NAME
    link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    link.symlink_to(target)
    with pytest.raises(init.ConfigError, match="refused: cti_token_not_a_file"):
        run(tmp_path, realm, *_cti())
    for name in ("../t.token", "demo-users.txt", "/etc/hosts"):
        with pytest.raises(init.ConfigError, match="KNOTS_CTI_TOKEN_FILE must be a file name"):
            run(tmp_path, realm, *_cti(f"KNOTS_CTI_TOKEN_FILE={name}"))


def test_check_cti_refuses_a_partial_env_file(tmp_path: Path) -> None:
    env = tmp_path / ".env.homelab"
    env.write_text(f"KNOTS_CTI_TAXII_URL={CTI_URL}\n")
    assert init.check_cti(env, tmp_path) == 2
    env.write_text("KNOTS_CTI_TAXII_URL=\n")
    assert init.check_cti(env, tmp_path) == 0


def _secrets_file(tmp_path: Path) -> Path:
    """The dev secrets file that cti_secret.py places the token into, as the dev-secrets
    service runs it."""
    path = tmp_path / "volume" / "dev-secrets.json"
    path.parent.mkdir(mode=0o700)
    path.write_text(json.dumps({"taxii-cti/api-token": "mock-value", "fortigate/api-token": "x"}))
    path.chmod(0o600)
    return path


def test_the_token_is_placed_atomically_and_privately(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new file is renamed over the old one, no temporary file is left, and the mock's
    reference is never touched. Again with the same token, nothing is written."""
    path = _secrets_file(tmp_path)
    token = _token()
    reference = f"taxii-cti/{CTI_INSTANCE}/api-token"
    before = path.stat().st_ino
    code = cti_secret.main([reference, "--file", str(path)], io.BytesIO(token.encode() + b"\n"))
    assert code == 0
    values = json.loads(path.read_text())
    assert values == {
        "taxii-cti/api-token": "mock-value",
        "fortigate/api-token": "x",
        reference: token,
    }
    assert path.stat().st_ino != before
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["dev-secrets.json"]
    out = capsys.readouterr()
    assert token not in out.out + out.err
    assert f"{reference} placed" in out.out
    unchanged = path.stat().st_ino
    assert cti_secret.main([reference, "--file", str(path)], io.BytesIO(token.encode())) == 0
    assert path.stat().st_ino == unchanged
    assert "unchanged" in capsys.readouterr().out


@pytest.mark.parametrize(
    "reference", ["taxii-cti/api-token", "fortigate/x/api-token", "taxii-cti/cti-x/password"]
)
def test_only_the_instances_own_reference_is_placed(tmp_path: Path, reference: str) -> None:
    path = _secrets_file(tmp_path)
    before = path.read_bytes()
    code = cti_secret.main([reference, "--file", str(path)], io.BytesIO(_token().encode()))
    assert code == 2
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("content", "code"),
    [(b"", "empty"), (b"a\nb", "multiline"), (b"a b", "whitespace"), (b"K=v", "invalid")],
)
def test_the_placement_refuses_what_init_refuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes, code: str
) -> None:
    path = _secrets_file(tmp_path)
    reference = f"taxii-cti/{CTI_INSTANCE}/api-token"
    assert cti_secret.main([reference, "--file", str(path)], io.BytesIO(content)) == 2
    assert f"cti_token_{code}" in capsys.readouterr().err
    assert init.token_refusal(content) == f"cti_token_{code}"


def test_a_missing_secrets_file_is_refused(tmp_path: Path) -> None:
    missing = tmp_path / "none" / "dev-secrets.json"
    reference = f"taxii-cti/{CTI_INSTANCE}/api-token"
    assert cti_secret.main([reference, "--file", str(missing)], io.BytesIO(b"dummy")) == 2
    assert not missing.exists()


def _place(tmp_path: Path, extra: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    """lib.sh's place_cti_token with a fake docker, which records its arguments and its
    standard input: the token goes on stdin only."""
    record = tmp_path / "record"
    record.mkdir()
    script = (
        f". {ROOT / 'scripts' / 'homelab' / 'lib.sh'}; load_env; "
        f'docker() {{ printf "%s\\n" "$@" > {record}/argv; cat > {record}/stdin; '
        'echo "cti-secret: placed (value not shown)"; }; place_cti_token'
    )
    done = subprocess.run(  # noqa: S603 - bash with a fixed script
        ["/bin/bash", "-c", script],
        env={
            "PATH": "/usr/bin:/bin",
            "KNOTS_ENV_FILE": str(_env_file(tmp_path, extra)),
            "KNOTS_SECRETS_DIR": str(tmp_path / "homelab" / "secrets"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    return done, record


def test_the_reset_places_the_token_through_stdin_only(tmp_path: Path) -> None:
    token = _token()
    _place_token(tmp_path, token + "\n")
    extra = "".join(f"{s}\n" for s in CTI_SETTINGS)
    done, record = _place(tmp_path, extra)
    assert done.returncode == 0, done.stderr
    argv = (record / "argv").read_text().splitlines()
    assert (record / "stdin").read_text() == token + "\n"
    assert token not in "\n".join(argv) + done.stdout + done.stderr
    assert argv[argv.index("run") :] == [
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "-v",
        f"{ROOT}/scripts/homelab/cti_secret.py:/opt/homelab/cti_secret.py:ro",
        "--entrypoint",
        "python",
        "dev-secrets",
        "-I",
        "/opt/homelab/cti_secret.py",
        "taxii-cti/cti-opencti/api-token",
    ]
    assert "taxii-cti/cti-opencti/api-token" in done.stdout


def test_without_the_cti_source_the_reset_places_nothing(tmp_path: Path) -> None:
    done, record = _place(tmp_path, "KNOTS_CTI_TAXII_URL=\nKNOTS_CTI_TOKEN_FILE=\n")
    assert done.returncode == 0, done.stderr
    assert done.stdout == done.stderr == ""
    assert not (record / "argv").exists()


def test_a_refused_cti_source_stops_the_reset_before_docker(tmp_path: Path) -> None:
    _place_token(tmp_path, _token(), 0o644)
    done, record = _place(tmp_path, "".join(f"{s}\n" for s in CTI_SETTINGS))
    assert done.returncode != 0
    assert "cti_token_readable_by_others" in done.stderr
    assert not (record / "argv").exists()


def test_the_reset_places_the_token_before_the_demo_reset() -> None:
    text = (ROOT / "scripts" / "homelab" / "reset.sh").read_text()
    assert text.index("place_cti_token") < text.index('scripts/demo_reset.sh "$@"')


def test_the_local_and_e2e_environments_never_name_the_cti_source() -> None:
    """``make demo-reset`` and the e2e stacks never use the settings (AN-039)."""
    for path in (ROOT / ".env.example", *sorted((ROOT / "e2e").glob("**/*.env*"))):
        if path.is_file() and "node_modules" not in path.parts:
            assert "KNOTS_CTI_" not in path.read_text(), path


def _subject_key_check() -> str:
    script = (ROOT / "scripts" / "homelab" / "check-secrets.sh").read_text()
    found = re.search(r"--entrypoint python dev-secrets -I -c \\\n\s+'([^']+)'", script)
    assert found is not None, "check-secrets.sh checks the subject key"
    return found.group(1)


@pytest.mark.parametrize(
    ("entries", "ok"),
    [
        ({"insider/subject-key": "k" * 43, "fortigate/api-token": "t" * 43}, True),
        ({"fortigate/api-token": "t" * 43}, False),
        ({"insider/subject-key": "short"}, False),
        ({"insider/subject-key": 12345}, False),
    ],
)
def test_check_secrets_wants_the_subject_key_and_prints_nothing(
    tmp_path: Path, entries: dict[str, object], ok: bool
) -> None:
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps(entries))
    done = subprocess.run(  # noqa: S603 - the script's own check, a fixed interpreter
        ["python3", "-I", "-c", _subject_key_check(), str(path)],  # noqa: S607 - python3 from PATH
        capture_output=True,
        text=True,
        check=False,
    )
    assert (done.returncode == 0) is ok
    assert done.stdout == ""
    assert "k" * 43 not in done.stderr


INIT = HERE.parent / "init.py"


class _Terminal(io.StringIO):
    """A stand-in for a terminal on standard output."""

    def isatty(self) -> bool:
        return True


def _paths(tmp_path: Path) -> tuple[Path, Path, Path]:
    secrets_dir = tmp_path / "homelab" / "secrets"
    return tmp_path / "homelab" / ".env.homelab", secrets_dir / "u.txt", secrets_dir / "t.txt"


def _argv(tmp_path: Path, realm: Path) -> list[str]:
    env, users, seeds = _paths(tmp_path)
    return ["--env", str(env), "--realm", str(realm), "--users", str(users), "--totp", str(seeds)]


def _generated(tmp_path: Path) -> dict[str, str]:
    """Every generated value by its name in the output (read from the test's own files)."""
    env, users, seeds = _paths(tmp_path)
    values = init.parse_env(env.read_text())
    found = {key: values[key] for key in init.SECRETS}
    found |= {f"demo user {name}": value for name, value in init.read_users(users).items()}
    found |= {f"demo code {name}": value for name, value in init.read_users(seeds).items()}
    return found


def _leaked(generated: dict[str, str], output: str) -> list[str]:
    """The names whose value appears in ``output`` (names only, so a failure prints no value)."""
    return sorted(name for name, value in generated.items() if value in output)


def _main(
    tmp_path: Path,
    realm: Path,
    monkeypatch: pytest.MonkeyPatch,
    out: io.StringIO,
    show: str | None = None,
) -> int:
    monkeypatch.setattr(sys, "stdout", out)
    if show is None:
        monkeypatch.delenv(init.SHOW_SECRETS, raising=False)
    else:
        monkeypatch.setenv(init.SHOW_SECRETS, show)
    return init.main(_argv(tmp_path, realm))


def test_without_a_terminal_no_value_is_printed_and_each_secret_is_named(
    tmp_path: Path, realm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deploy script's log (nohup): env secrets, demo passwords and seeds by name and file."""
    out = io.StringIO()
    assert _main(tmp_path, realm, monkeypatch, out) == 0
    text = out.getvalue()
    generated = _generated(tmp_path)
    assert len(generated) == len(init.SECRETS) + 4
    assert _leaked(generated, text) == []
    assert "values not shown" in text
    assert "shown this once" not in text
    env, users, seeds = _paths(tmp_path)
    for key in init.SECRETS:
        assert re.search(rf"^  {key} +in {re.escape(str(env))}$", text, re.M), key
    for name in ("rkeller", "avogel"):
        assert re.search(rf"^  demo user {name} +in {re.escape(str(users))}$", text, re.M), name
        assert re.search(rf"^  demo code {name} +in {re.escape(str(seeds))}$", text, re.M), name


@pytest.mark.parametrize("kind", ["env", "user", "code"])
def test_without_a_terminal_a_later_run_names_only_the_new_secret(
    tmp_path: Path, realm: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """One new secret of each kind on a later run (an upgrade): named, its value not shown."""
    assert _main(tmp_path, realm, monkeypatch, io.StringIO()) == 0
    env, users, seeds = _paths(tmp_path)
    path, prefix, name = {
        "env": (env, "VIBESOAR_WORKER_DB_PASSWORD=", "VIBESOAR_WORKER_DB_PASSWORD"),
        "user": (users, "avogel ", "demo user avogel"),
        "code": (seeds, "avogel ", "demo code avogel"),
    }[kind]
    path.write_text(
        "".join(line for line in path.read_text().splitlines(True) if not line.startswith(prefix))
    )
    out = io.StringIO()
    assert _main(tmp_path, realm, monkeypatch, out) == 0
    text = out.getvalue()
    assert _leaked(_generated(tmp_path), text) == []
    named = re.findall(r"^  (\S.*?) +in (\S+)$", text, re.M)
    assert named == [(name, str(path))]


def test_on_a_terminal_the_values_are_shown_as_before(
    tmp_path: Path, realm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _Terminal()
    assert _main(tmp_path, realm, monkeypatch, out) == 0
    text = out.getvalue()
    generated = _generated(tmp_path)
    assert _leaked(generated, text) == sorted(generated)
    assert "New secrets, shown this once" in text
    assert "values not shown" not in text


def test_show_secrets_yes_on_a_terminal_shows_them(
    tmp_path: Path, realm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _Terminal()
    assert _main(tmp_path, realm, monkeypatch, out, show="yes") == 0
    generated = _generated(tmp_path)
    assert _leaked(generated, out.getvalue()) == sorted(generated)


def test_show_secrets_no_on_a_terminal_names_them_only(
    tmp_path: Path, realm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _Terminal()
    assert _main(tmp_path, realm, monkeypatch, out, show="no") == 0
    assert _leaked(_generated(tmp_path), out.getvalue()) == []
    assert "values not shown" in out.getvalue()


@pytest.mark.parametrize("show", ["yes", "YES", " yes "])
def test_show_secrets_yes_without_a_terminal_is_refused_before_anything_is_generated(
    tmp_path: Path,
    realm: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    show: str,
) -> None:
    out = io.StringIO()
    assert _main(tmp_path, realm, monkeypatch, out, show=show) == 2
    assert out.getvalue() == ""
    assert "SHOW_SECRETS=yes refused: standard output is not a terminal" in capsys.readouterr().err
    assert not any(path.exists() for path in _paths(tmp_path))


@pytest.mark.parametrize("show", ["1", "true", "maybe"])
def test_any_other_show_secrets_value_is_refused(
    tmp_path: Path,
    realm: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    show: str,
) -> None:
    assert _main(tmp_path, realm, monkeypatch, _Terminal(), show=show) == 2
    assert "SHOW_SECRETS must be yes or no" in capsys.readouterr().err
    assert not any(path.exists() for path in _paths(tmp_path))


def _read_until_closed(leader: int) -> list[bytes]:
    """Every chunk the child writes to the pseudo-terminal. A read of the leader raises EIO
    (an ``OSError``) once the child closed the terminal."""
    chunks: list[bytes] = []
    while True:
        try:
            chunk = os.read(leader, 4096)
        except OSError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return chunks


def _run_script(
    tmp_path: Path, realm: Path, terminal: bool, show: str | None = None
) -> tuple[int, str, str]:
    """``python3 -I init.py`` as the Makefile runs it, with standard output a pseudo-terminal
    or a pipe; returns the exit code, standard output and standard error."""
    environ = {k: v for k, v in os.environ.items() if k != init.SHOW_SECRETS}
    if show is not None:
        environ[init.SHOW_SECRETS] = show
    command = [sys.executable, "-I", str(INIT), *_argv(tmp_path, realm)]
    if not terminal:
        done = subprocess.run(  # noqa: S603 - this interpreter and the script under test
            command, env=environ, capture_output=True, text=True, check=False, timeout=60
        )
        return done.returncode, done.stdout, done.stderr
    leader, follower = pty.openpty()
    with subprocess.Popen(  # noqa: S603 - this interpreter and the script under test
        command, env=environ, stdout=follower, stderr=subprocess.PIPE
    ) as proc:
        os.close(follower)
        chunks = _read_until_closed(leader)
        os.close(leader)
        stderr = proc.stderr.read().decode() if proc.stderr else ""
        code = proc.wait(timeout=60)
    return code, b"".join(chunks).decode().replace("\r\n", "\n"), stderr


def test_the_script_shows_the_values_on_a_pseudo_terminal(tmp_path: Path, realm: Path) -> None:
    code, out, _ = _run_script(tmp_path, realm, terminal=True)
    assert code == 0
    generated = _generated(tmp_path)
    assert _leaked(generated, out) == sorted(generated)
    assert "New secrets, shown this once" in out


def test_the_script_writes_no_value_into_a_pipe(tmp_path: Path, realm: Path) -> None:
    code, out, err = _run_script(tmp_path, realm, terminal=False)
    assert code == 0
    generated = _generated(tmp_path)
    assert _leaked(generated, out + err) == []
    assert all(f"  {name} " in out for name in generated)


def test_the_script_refuses_show_secrets_into_a_pipe(tmp_path: Path, realm: Path) -> None:
    code, out, err = _run_script(tmp_path, realm, terminal=False, show="yes")
    assert (code, out) == (2, "")
    assert "SHOW_SECRETS=yes refused" in err
    assert not any(path.exists() for path in _paths(tmp_path))


def test_the_script_shows_them_with_show_secrets_on_a_pseudo_terminal(
    tmp_path: Path, realm: Path
) -> None:
    code, out, _ = _run_script(tmp_path, realm, terminal=True, show="yes")
    assert code == 0
    generated = _generated(tmp_path)
    assert _leaked(generated, out) == sorted(generated)
