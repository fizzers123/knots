"""OpenBao in the demo stack, checked statically (FT-060 step 2, ADR 0026): the compose
services, the server configuration, the policies and the start script (run with ``sh`` on
the host, in temporary folders). The live proof is step B on slot 2."""

import os
import re
import stat
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
OPENBAO = ROOT / "infra" / "openbao"
COMPOSE = yaml.safe_load((ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES: dict[str, dict[str, object]] = COMPOSE["services"]


class _ComposeLoader(yaml.SafeLoader):
    """Compose's merge tags (``!override``, ``!reset``) read as their plain value."""


def _plain(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> object:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    assert isinstance(node, yaml.ScalarNode)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _plain)
ISOLATED = yaml.load(
    (ROOT / "e2e" / "stack" / "docker-compose.isolated.yml").read_text(encoding="utf-8"),
    Loader=_ComposeLoader,  # noqa: S506 - a SafeLoader subclass
)
IMAGES = tomllib.loads((ROOT / "licenses-allowlist.toml").read_text(encoding="utf-8"))["images"]
CONFIG = (OPENBAO / "openbao.hcl").read_text(encoding="utf-8")
PROFILE = ["${KNOTS_OPENBAO:-openbao}"]
OWN_VOLUMES = {"openbao-data", "openbao-seal", "openbao-seeder"}


def _list(service: dict[str, object], key: str) -> list[str]:
    found = service.get(key, [])
    assert isinstance(found, list)
    return [str(item) for item in found]


def _env(service: dict[str, object]) -> dict[str, str]:
    found = service.get("environment", {})
    assert isinstance(found, dict)
    return {str(k): str(v) for k, v in found.items()}


def _code(text: str) -> str:
    """The HCL without comments."""
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def test_openbao_is_opt_in_pinned_and_unpublished() -> None:
    openbao = SERVICES["openbao"]
    listed = IMAGES["openbao"]
    assert openbao["image"] == f"{listed['image']}@{listed['digest']}"
    assert listed["image"] == "quay.io/openbao/openbao:2.7.2"
    assert openbao["profiles"] == PROFILE
    assert SERVICES["openbao-bootstrap"]["profiles"] == PROFILE
    assert "ports" not in openbao, "the compose network only"
    assert "ports" not in SERVICES["openbao-bootstrap"]
    assert "build" not in openbao, "the vendor's image, unmodified (ADR 0026 I2)"
    command = " ".join(_list(openbao, "command") + _list(openbao, "entrypoint"))
    assert "-dev" not in command
    assert "server -config=/opt/knots-openbao/openbao.hcl" in command
    assert openbao["cap_drop"] == ["ALL"]
    assert "IPC_LOCK" not in _list(openbao, "cap_add")
    assert openbao["security_opt"] == ["no-new-privileges:true"]


def test_each_volume_of_openbao_is_its_own_and_mounted_where_needed_only() -> None:
    assert _list(SERVICES["openbao"], "volumes") == [
        "./openbao:/opt/knots-openbao:ro",
        "openbao-data:/openbao/file",
        "openbao-seal:/openbao/seal",
        "openbao-seeder:/openbao/seeder",
    ]
    assert _list(SERVICES["openbao-bootstrap"], "volumes") == [
        "./openbao:/opt/knots-openbao:ro",
        "dev-secrets:/run/vibesoar/secrets:ro",
        "openbao-seeder:/run/openbao/seeder:ro",
        "openbao-approle:/run/vibesoar/openbao",
    ]
    for name, service in SERVICES.items():
        mounted = {v.split(":", 1)[0] for v in _list(service, "volumes")}
        if name != "openbao":
            assert not mounted & (OWN_VOLUMES - {"openbao-seeder"}), name
        if name not in {"openbao", "openbao-bootstrap"}:
            assert "openbao-seeder" not in mounted, name
        if name not in {"worker", "openbao-bootstrap"}:
            assert "openbao-approle" not in mounted, name
    assert "openbao-approle:/run/vibesoar/openbao:ro" in _list(SERVICES["worker"], "volumes")
    for volume in (*OWN_VOLUMES, "openbao-approle"):
        assert volume in COMPOSE["volumes"], volume


def test_the_worker_switches_to_openbao_only_when_asked() -> None:
    environment = _env(SERVICES["worker"])
    assert environment["VIBESOAR_SECRETS_PROVIDER"] == "${KNOTS_SECRETS_PROVIDER:-file}"
    assert environment["VIBESOAR_VAULT_ADDR"] == "http://openbao:8200"
    assert environment["VIBESOAR_VAULT_ROLE_ID_FILE"] == "/run/vibesoar/openbao/role-id"
    secret_id_file = environment["VIBESOAR_VAULT_SECRET_ID_FILE"]
    assert secret_id_file == "/run/vibesoar/openbao/secret-id"  # noqa: S105 - a path
    assert environment["VIBESOAR_SECRETS_PLAIN_HTTP_HOSTS"] == "mock-world,openbao"
    depends = SERVICES["worker"]["depends_on"]
    assert isinstance(depends, dict)
    assert depends["openbao-bootstrap"] == {
        "condition": "service_completed_successfully",
        "required": False,
    }


def test_the_api_keeps_the_dev_file_and_sees_nothing_of_openbao() -> None:
    environment = _env(SERVICES["api"])
    assert not any("VAULT" in key or key == "VIBESOAR_SECRETS_PROVIDER" for key in environment)
    assert not any("openbao" in volume for volume in _list(SERVICES["api"], "volumes"))


def test_the_bootstrap_runs_after_openbao_and_the_dev_secrets() -> None:
    bootstrap = SERVICES["openbao-bootstrap"]
    assert bootstrap["image"] == "vibesoar-backend:dev"
    assert bootstrap["restart"] == "no"
    assert bootstrap["depends_on"] == {
        "openbao": {"condition": "service_healthy"},
        "dev-secrets": {"condition": "service_completed_successfully"},
    }
    command = _list(bootstrap, "command")
    assert command[:3] == ["python", "-I", "/opt/knots-openbao/openbao_bootstrap.py"]
    assert command[command.index("--owner") + 1] == "10001:10001"
    assert bootstrap["cap_drop"] == ["ALL"]


def test_the_isolated_stack_runs_the_bootstrap_on_its_own_image() -> None:
    services = ISOLATED["services"]
    assert services["openbao-bootstrap"]["image"] == "vibesoar-backend:${E2E_IMAGE_TAG:-e2e}"
    assert "openbao" not in services, "the pinned image and no port, as in the base file"


def test_the_server_configuration_is_not_dev_mode_and_calls_nothing_out() -> None:
    code = _code(CONFIG)
    assert re.search(r'storage "raft" \{\s*path\s*= "/openbao/file"', code)
    assert re.search(
        r'seal "static" \{[^}]*current_key\s*= "file:///openbao/seal/unseal.key"', code
    )
    assert re.search(r"\bui\s*= false", code)
    assert re.search(r'audit "file" "stdout"', code)
    for absent in ("telemetry", "plugin_directory", "plugin_auto", "dev", "unauthenticated"):
        assert absent not in code, absent
    for path in re.findall(r'path\s*= "(/opt/knots-openbao/[^"]+)"', code):
        assert (OPENBAO / Path(path).name).is_file(), path


def test_the_self_initialisation_sets_up_kv_v2_approle_and_both_roles() -> None:
    code = _code(CONFIG)
    for path in (
        "sys/mounts/secret",
        "sys/auth/approle",
        "sys/policies/acl/knots-worker",
        "sys/policies/acl/knots-seeder",
        "auth/approle/role/knots-worker",
        "auth/approle/role/knots-seeder/custom-secret-id",
    ):
        assert f'path      = "{path}"' in code, path
    assert re.search(r'options = \{\s*version = "2"\s*\}', code)
    assert 'token_policies     = ["knots-worker"]' in code


def _rules(name: str) -> dict[str, list[str]]:
    code = _code((OPENBAO / f"{name}.hcl").read_text(encoding="utf-8"))
    return {
        path: re.findall(r'"([a-z]+)"', caps)
        for path, caps in re.findall(r'path "([^"]+)" \{\s*capabilities = \[([^\]]*)\]', code)
    }


def test_the_worker_policy_reads_the_connectors_paths_only() -> None:
    assert _rules("knots-worker") == {"secret/data/knots/*": ["read"]}


def test_the_seeder_policy_writes_connector_secrets_and_the_worker_secret_id_only() -> None:
    rules = _rules("knots-seeder")
    assert rules == {
        "secret/data/knots/*": ["create", "read", "update"],
        "auth/approle/role/knots-worker/role-id": ["read"],
        "auth/approle/role/knots-worker/secret-id": ["update"],
        "auth/approle/role/knots-worker/secret-id/destroy": ["update"],
    }
    assert not any(path.startswith("sys/") for path in rules)


def _start(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ["PATH"],
        "KNOTS_OPENBAO_SEAL_DIR": str(tmp_path / "seal"),
        "KNOTS_OPENBAO_SEEDER_DIR": str(tmp_path / "seeder"),
        "KNOTS_OPENBAO_DATA_DIR": str(tmp_path / "data"),
        "KNOTS_OPENBAO_OWNER": f"{os.getuid()}:{os.getgid()}",
    }
    return subprocess.run(  # noqa: S603 - our own script, fixed arguments
        ["sh", str(OPENBAO / "start.sh"), "echo", "server started"],  # noqa: S607 - sh from the test's own PATH
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def folders(tmp_path: Path) -> Path:
    for name in ("seal", "seeder", "data"):
        (tmp_path / name).mkdir()
    return tmp_path


def test_the_first_start_generates_the_seal_key_and_the_seeder_secret(folders: Path) -> None:
    result = _start(folders)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("server started")
    key = folders / "seal" / "unseal.key"
    seeder = folders / "seeder" / "secret-id"
    for path in (key, seeder):
        text = path.read_text(encoding="utf-8")
        assert re.fullmatch(r"[0-9a-f]{64}", text), "64 hex characters, no newline"
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert text not in result.stdout + result.stderr
    assert key.read_text(encoding="utf-8") != seeder.read_text(encoding="utf-8")


def test_a_later_start_keeps_both(folders: Path) -> None:
    assert _start(folders).returncode == 0
    storage_the_server_wrote = folders / "data" / "raft"
    storage_the_server_wrote.mkdir()
    before = [(folders / p).read_bytes() for p in ("seal/unseal.key", "seeder/secret-id")]
    assert _start(folders).returncode == 0
    after = [(folders / p).read_bytes() for p in ("seal/unseal.key", "seeder/secret-id")]
    assert after == before


@pytest.mark.parametrize("lost", ["seal/unseal.key", "seeder/secret-id"])
def test_a_lost_file_next_to_existing_storage_stops_the_start(folders: Path, lost: str) -> None:
    assert _start(folders).returncode == 0
    (folders / "data" / "raft").mkdir()
    path = folders / lost
    path.chmod(0o600)
    path.unlink()
    result = _start(folders)
    assert result.returncode == 1
    assert "refusing to generate a new one" in result.stderr
    assert "server started" not in result.stdout
    assert not path.exists()


def test_an_empty_seal_key_is_never_overwritten(folders: Path) -> None:
    (folders / "seal" / "unseal.key").write_text("", encoding="utf-8")
    result = _start(folders)
    assert result.returncode == 1
    assert (folders / "seal" / "unseal.key").read_text(encoding="utf-8") == ""
