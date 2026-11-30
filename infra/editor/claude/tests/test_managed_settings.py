"""The managed settings of Claude Code in the editor (``managed-settings.json``, ADR 0022
E5): claude.ai sign-in only, no web fetch or search, no MCP servers, no hooks but KNOTS',
nothing non-essential on the network, and only keys documented for Claude Code 2.1.x
(the README cites the page of each)."""

import json
import re
from pathlib import Path
from typing import Final

from knots_claude import hook

CLAUDE: Final = Path(__file__).resolve().parents[1]
MANAGED: Final = json.loads((CLAUDE / "managed-settings.json").read_text())
EDITOR: Final = json.loads((CLAUDE / "editor-settings.json").read_text())
README: Final = (CLAUDE / "README.md").read_text()

DOCUMENTED: Final = {
    "forceLoginMethod",
    "permissions",
    "allowManagedPermissionRulesOnly",
    "allowManagedHooksOnly",
    "allowManagedMcpServersOnly",
    "allowedMcpServers",
    "enableAllProjectMcpServers",
    "disableClaudeAiConnectors",
    "enableArtifact",
    "strictKnownMarketplaces",
    "skipWebFetchPreflight",
    "cleanupPeriodDays",
    "env",
    "hooks",
}


def test_only_documented_keys_each_cited_in_the_readme() -> None:
    assert set(MANAGED) == DOCUMENTED
    for key in [*DOCUMENTED, *(f"permissions.{k}" for k in MANAGED["permissions"])]:
        assert f"`{key}`" in README, key
    assert README.count("https://code.claude.com/docs/en/") >= 10


def test_claude_ai_accounts_only_and_no_way_around_the_rules() -> None:
    """The organisation is a drop-in, only when configured; the person accepts every edit."""
    assert MANAGED["forceLoginMethod"] == "claudeai"
    assert "forceLoginOrgUUID" not in MANAGED
    permissions = MANAGED["permissions"]
    assert permissions["disableBypassPermissionsMode"] == "disable"
    assert permissions["disableAutoMode"] == "disable"
    assert permissions["defaultMode"] == "default"
    assert permissions["blockReadsOutsideWorkingDirectories"] is True
    assert MANAGED["allowManagedPermissionRulesOnly"] is True
    assert MANAGED["allowManagedHooksOnly"] is True


def test_no_web_fetch_no_web_search_and_the_shell_is_make_nb_test() -> None:
    permissions = MANAGED["permissions"]
    assert {"WebFetch", "WebSearch"} <= set(permissions["deny"])
    assert permissions["allow"] == ["Bash(make nb-test)", "Bash(make nb-test *)"]
    assert MANAGED["skipWebFetchPreflight"] is True


def test_no_mcp_server_no_connector_no_marketplace_no_artifact() -> None:
    assert MANAGED["allowManagedMcpServersOnly"] is True
    assert MANAGED["allowedMcpServers"] == []
    assert MANAGED["enableAllProjectMcpServers"] is False
    assert MANAGED["disableClaudeAiConnectors"] is True
    assert MANAGED["strictKnownMarketplaces"] == []
    assert MANAGED["enableArtifact"] is False


def test_nothing_non_essential_on_the_network_and_the_proxy_set() -> None:
    env = MANAGED["env"]
    for name in (
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_TELEMETRY",
        "DO_NOT_TRACK",
        "DISABLE_ERROR_REPORTING",
        "DISABLE_AUTOUPDATER",
        "DISABLE_UPDATES",
        "DISABLE_FEEDBACK_COMMAND",
        "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
        "DISABLE_GROWTHBOOK",
        "CLAUDE_CODE_DISABLE_ARTIFACT",
        "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL",
    ):
        assert env[name] == "1", name
    assert env["ENABLE_CLAUDEAI_MCP_SERVERS"] == "false"
    assert env["HTTPS_PROXY"] == "http://egress:3128"
    vs_code_extension_env = {
        e["name"]: e["value"] for e in EDITOR["claudeCode.environmentVariables"]
    }
    assert vs_code_extension_env == env


def test_no_secret_and_no_host_but_the_proxy() -> None:
    text = json.dumps(MANAGED) + json.dumps(EDITOR)
    assert not re.search(r"(?i)api[_-]?key|token|password|secret|sk-ant", text)
    hosts = set(re.findall(r"https?://([^/\":]+)", text))
    assert hosts == {"egress"}


def test_every_hook_runs_knots_own_module_and_names_a_handler() -> None:
    commands = [
        (event, handler)
        for event, groups in MANAGED["hooks"].items()
        for group in groups
        for handler in group["hooks"]
    ]
    assert {e for e, _ in commands} == {
        "SessionStart",
        "SessionEnd",
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
    }
    for _, handler in commands:
        assert handler["type"] == "command"
        prefix = "/opt/knots/venv/bin/python -I -m knots_claude.hook "
        assert handler["command"].startswith(prefix)
        assert handler["command"].removeprefix(prefix) in hook.HANDLERS
    [guard] = MANAGED["hooks"]["PreToolUse"]
    assert set(guard["matcher"].split("|")) == hook.SHELL_TOOLS | hook.EDIT_TOOLS
    fails_closed = guard["hooks"][0]["onFailure"] == "block"
    assert fails_closed
    [edited] = MANAGED["hooks"]["PostToolUse"]
    assert set(edited["matcher"].split("|")) == hook.EDIT_TOOLS


def test_nginx_passes_the_guards_person_and_never_the_clients() -> None:
    nginx = "\n".join(
        line.split("#", 1)[0]
        for line in (CLAUDE.parents[1] / "docker" / "nginx.conf").read_text().splitlines()
    )
    location = nginx[nginx.index("location /editor/ {") :]
    location = location[: location.index("}")]
    assert "auth_request_set $editor_person $upstream_http_x_knots_editor_person;" in location
    assert "proxy_set_header X-Knots-Editor-Person $editor_person;" in location
    assert location.count("X-Knots-Editor-Person") == 1
