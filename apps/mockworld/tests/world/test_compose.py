"""The compose wiring of the mock world (LV-010): loopback only, tokens from the volume,
the API and the worker reach it over HTTP by default."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
COMPOSE = ROOT / "infra" / "docker-compose.yml"
SECRETS_FILE = "/run/vibesoar/secrets/dev-secrets.json"
ADMIN_FILE = "/run/vibesoar/mock-world-admin/mock-world-admin.json"
ADMIN_VOLUME = "mock-world-admin:/run/vibesoar/mock-world-admin:ro"


def _services() -> dict[str, dict[str, object]]:
    loaded = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    services = loaded["services"]
    assert isinstance(services, dict)
    return services


def test_the_mock_world_listens_on_loopback_and_reads_the_tokens_read_only() -> None:
    service = _services()["mock-world"]
    assert service["command"] == ["vs-mockworld", "serve"]
    assert service["ports"] == ["127.0.0.1:8010:8010"]
    assert service["volumes"] == ["dev-secrets:/run/vibesoar/secrets:ro", ADMIN_VOLUME]
    environment = service["environment"]
    assert isinstance(environment, dict)
    assert environment["VIBESOAR_DEV_SECRETS_FILE"] == SECRETS_FILE
    assert environment["VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE"] == ADMIN_FILE
    assert not any("TOKEN" in str(key).upper() for key in environment)


def test_the_admin_token_is_generated_into_its_own_volume() -> None:
    parts = _services()["dev-secrets"]["command"]
    assert isinstance(parts, list)
    command = " ".join(str(part) for part in parts)
    assert f"vs-mockworld dev-secrets --file {SECRETS_FILE} --admin-file {ADMIN_FILE}" in command


def test_only_the_mock_world_and_the_worker_mount_the_admin_token() -> None:
    """LR-6: the admin token is never in the API's files or environment."""
    for name, service in _services().items():
        raw_volumes = service.get("volumes", [])
        assert isinstance(raw_volumes, list)
        volumes = [str(v) for v in raw_volumes]
        environment = service.get("environment", {})
        assert isinstance(environment, dict)
        mounted = any(v.startswith("mock-world-admin:") for v in volumes)
        named = "VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE" in environment
        if name in {"mock-world", "worker"}:
            assert ADMIN_VOLUME in volumes, name
            assert environment["VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE"] == ADMIN_FILE
        elif name == "dev-secrets":
            assert "mock-world-admin:/run/vibesoar/mock-world-admin" in volumes
        else:
            assert not mounted, name
            assert not named, name


def test_api_and_worker_use_the_world_over_http_by_default() -> None:
    for name in ("api", "worker"):
        service = _services()[name]
        environment = service["environment"]
        assert isinstance(environment, dict)
        assert environment["VIBESOAR_DEMO_CONNECTORS"] == "${VIBESOAR_DEMO_CONNECTORS:-http}"
        assert environment["VIBESOAR_MOCK_WORLD_URL"] == "http://mock-world:8010"
        depends = service["depends_on"]
        assert isinstance(depends, dict)
        assert depends["mock-world"] == {"condition": "service_healthy"}, name


def test_the_image_contains_the_mock_world() -> None:
    dockerfile = (ROOT / "infra" / "docker" / "backend.Dockerfile").read_text(encoding="utf-8")
    assert "COPY apps/mockworld /context/apps/mockworld" in dockerfile
    assert "COPY --from=context /context/apps/mockworld apps/mockworld" in dockerfile
