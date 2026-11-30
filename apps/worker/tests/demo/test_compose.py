"""Bug 1: the containers get the mock tokens through the dev secrets provider.

The worker's (and the API's) mocks read ``<id>/api-token``; neither compose nor make dev
provided it, so every connector call failed with SecretNotFoundError in the e2e run.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
COMPOSE = ROOT / "infra" / "docker-compose.yml"
SECRETS_FILE = "/run/vibesoar/secrets/dev-secrets.json"


def _services() -> dict[str, dict[str, object]]:
    loaded = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    services = loaded["services"]
    assert isinstance(services, dict)
    return services


def test_dev_secrets_service_generates_the_tokens() -> None:
    """LR-6: the mock world's admin token is generated into a volume of its own. The
    service runs as root to hand the fresh volume to uid 10001, then exits."""
    service = _services()["dev-secrets"]
    parts = service["command"]
    assert isinstance(parts, list)
    command = " ".join(str(part) for part in parts)
    assert f"vs-sim dev-secrets --file {SECRETS_FILE}" in command
    assert service["volumes"] == [
        "dev-secrets:/run/vibesoar/secrets",
        "mock-world-admin:/run/vibesoar/mock-world-admin",
    ]
    assert service["user"] == "0:0"


def test_api_and_worker_read_the_tokens_read_only() -> None:
    """The secrets volume and the source tree, both read only. The content repository
    (NB-076, ADR 0022 E3) in its own volume: the API writes it (a draft's submit), the
    worker reads it; the editor's drafts volume only for the API. The worker alone also
    reads the mock world's admin token, for its canaries (LR-6), and the scenario
    server's password (LR-8), both read only, and its OpenBao AppRole files (FT-060),
    read only, written by openbao-bootstrap. NB-060: the notebooks with the kernel host
    by default."""
    for name in ("api", "worker"):
        service = _services()[name]
        environment = service["environment"]
        assert isinstance(environment, dict)
        assert environment["VIBESOAR_DEV_SECRETS_FILE"] == SECRETS_FILE, name
        if name == "api":
            content = [
                "content-repo:/var/lib/knots/content.git",
                "editor-drafts:/var/lib/knots/drafts",
            ]
        else:
            content = ["content-repo:/var/lib/knots/content.git:ro"]
        admin = ["mock-world-admin:/run/vibesoar/mock-world-admin:ro"] if name == "worker" else []
        scenario = (
            [
                "scenario-db-secrets:/run/vibesoar/scenario-db:ro",
                "openbao-approle:/run/vibesoar/openbao:ro",
            ]
            if name == "worker"
            else []
        )
        assert service["volumes"] == [
            "dev-secrets:/run/vibesoar/secrets:ro",
            *admin,
            "..:/flows-repo:ro",
            *content,
            *scenario,
        ], name
        assert environment["VIBESOAR_FLOWS_REPOSITORY"] == "/var/lib/knots/content.git", name
        assert environment["VIBESOAR_CONNECTOR_SOURCE"] == "${VIBESOAR_CONNECTOR_SOURCE:-notebooks}"
        assert environment["VIBESOAR_KERNELS_ENABLED"] == "${VIBESOAR_KERNELS_ENABLED:-true}"
        depends = service["depends_on"]
        assert isinstance(depends, dict)
        assert depends["dev-secrets"] == {"condition": "service_completed_successfully"}, name


def test_no_token_value_is_in_the_compose_file() -> None:
    for service in _services().values():
        environment = service.get("environment", {})
        assert isinstance(environment, dict)
        assert not any("TOKEN" in str(key).upper() for key in environment)
