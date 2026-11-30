"""LV-020: the compose wiring the live reset relies on.

The reset starts the worker with canaries off and a day's lookback and recreates it with
the defaults afterwards; scenario runs get their scratch server; the isolated e2e stack
changes ports and images only.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
COMPOSE = ROOT / "infra" / "docker-compose.yml"
ISOLATED = ROOT / "e2e" / "stack" / "docker-compose.isolated.yml"


def _services(path: Path) -> dict[str, dict[str, object]]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    services = loaded["services"]
    assert isinstance(services, dict)
    return services


def test_the_worker_takes_the_reset_knobs_with_safe_defaults() -> None:
    environment = _services(COMPOSE)["worker"]["environment"]
    assert isinstance(environment, dict)
    assert environment["VIBESOAR_CANARY_ENABLED"] == "${VIBESOAR_CANARY_ENABLED:-true}"
    assert environment["VIBESOAR_SIGNALS_LOOKBACK_MINUTES"] == (
        "${VIBESOAR_SIGNALS_LOOKBACK_MINUTES:-60}"
    )
    assert environment["VIBESOAR_DETECTION_LOOKBACK_MINUTES"] == (
        "${VIBESOAR_DETECTION_LOOKBACK_MINUTES:-120}"
    )
    assert str(environment["VIBESOAR_SCENARIOS_SERVER_URL"]).endswith("@scenario-db:5432/postgres")


def test_the_scenario_server_is_ephemeral_and_internal() -> None:
    """Pinned by version and digest, as listed in licenses-allowlist.toml (ADR 0026 I4). No
    data volume: only its generated passwords, read only (LR-8)."""
    services = _services(COMPOSE)
    scratch = services["scenario-db"]
    assert scratch["image"] == (
        "postgres:16.14-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777"
    )
    assert scratch["tmpfs"] == ["/var/lib/postgresql/data"]
    assert "ports" not in scratch, "compose network only"
    assert scratch["volumes"] == ["scenario-db-secrets:/run/vibesoar/scenario-db:ro"]
    environment = services["worker"]["environment"]
    assert isinstance(environment, dict)
    assert "postgres:" not in str(environment["VIBESOAR_SCENARIOS_SERVER_URL"]), "no superuser"
    assert "local-dev-only" not in str(scratch), "a generated password, not a default"
    depends = services["worker"]["depends_on"]
    assert isinstance(depends, dict)
    assert depends["scenario-db"] == {"condition": "service_healthy"}
    assert depends["mock-world"] == {"condition": "service_healthy"}


def test_the_isolated_stack_changes_ports_and_images_only() -> None:
    raw = ISOLATED.read_text(encoding="utf-8")
    for port in ("55433", "18080", "18000", "18001", "18010", "14173"):
        assert f":-{port}}}:" in raw, port
    assert "vibesoar-backend:${E2E_IMAGE_TAG:-e2e}" in raw
    assert ":dev" not in raw.replace("`:dev`", "")
    assert "0.0.0.0:" not in raw
