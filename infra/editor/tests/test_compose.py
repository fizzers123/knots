"""The editor's service and its guard, checked statically (``infra/docker-compose.yml``,
``infra/docker/nginx.conf``): a container with no route to data, behind the session."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = yaml.safe_load((ROOT / "infra" / "docker-compose.yml").read_text())
SERVICES: dict[str, dict[str, object]] = COMPOSE["services"]
NGINX = "\n".join(
    line.split("#", 1)[0]
    for line in (ROOT / "infra" / "docker" / "nginx.conf").read_text().splitlines()
)


def _networks(service: dict[str, object]) -> list[str]:
    found = service.get("networks", ["default"])
    assert isinstance(found, list)
    return [str(n) for n in found]


def test_the_editor_network_is_internal_and_holds_only_web_and_the_editor() -> None:
    assert COMPOSE["networks"]["editor"] == {"internal": True}
    members = sorted(name for name, s in SERVICES.items() if "editor" in _networks(s))
    assert members == ["editor", "web"]
    assert _networks(SERVICES["editor"]) == ["editor"]


def test_nothing_with_data_shares_a_network_with_the_editor() -> None:
    """PostgreSQL, the API and the worker (the broker), the mock world (the TEST tenant),
    Keycloak and the scenario database are on other networks only."""
    for name in ("postgres", "api", "worker", "mock-world", "keycloak", "scenario-db"):
        assert "editor" not in _networks(SERVICES[name]), name


def test_the_editor_container_holds_nothing_and_may_do_little() -> None:
    editor = SERVICES["editor"]
    assert editor["profiles"] == ["editor"]
    assert "ports" not in editor
    assert "build" not in editor
    assert editor["pull_policy"] == "never"
    assert editor["read_only"] is True
    assert editor["cap_drop"] == ["ALL"]
    assert editor["security_opt"] == ["no-new-privileges:true"]
    assert editor["user"] == "10001:10001"
    volumes = editor["volumes"]
    assert isinstance(volumes, list)
    named_volumes_only = all(not str(v).startswith((".", "/")) for v in volumes)
    assert named_volumes_only
    assert [str(v).split(":")[0] for v in volumes] == ["editor-home", "editor-drafts"]
    environment = editor["environment"]
    assert isinstance(environment, dict)
    assert set(environment) == {"KNOTS_EDITOR_IDLE_MINUTES", "KNOTS_EDITOR_AI_ASSISTANT"}
    assert environment["KNOTS_EDITOR_AI_ASSISTANT"] == "off"


def _location(path: str) -> str:
    match = re.search(r"location " + re.escape(path) + r" \{([^}]*)\}", NGINX)
    assert match is not None, path
    return match.group(1)


def test_every_editor_request_asks_the_api_first() -> None:
    """The session cookie never reaches the editor; the host stays for code-server's
    websocket origin check."""
    editor = _location("/editor/")
    assert "auth_request /_editor_access;" in editor
    assert "set $editor_upstream http://editor:8080;" in editor
    assert 'proxy_set_header Cookie "";' in editor
    assert "proxy_set_header Host $http_host;" in editor
    assert editor.index("set $vibesoar_headers editor;") < editor.index("rewrite ")
    assert 'proxy_set_header Authorization "";' in editor
    guard = _location("= /_editor_access")
    assert "internal;" in guard
    assert "proxy_pass $api_upstream/api/v1/editor/access;" in guard
    assert "proxy_pass_request_body off;" in guard
    assert "proxy_method GET;" in guard
    assert 'proxy_set_header Upgrade "";' in guard
    assert "add_header" not in editor + guard
