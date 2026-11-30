"""The editor's egress proxy: only CONNECT, only port 443, only the reviewed Anthropic hosts,
only public addresses, and a log of hosts and byte counts, never a path, header or body."""

import asyncio
import json
import tomllib
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from typing import Final

import egress_proxy
import pytest
import yaml

EGRESS: Final = Path(__file__).resolve().parents[1]
ROOT: Final = EGRESS.parents[2]
ALLOWLIST: Final = EGRESS / "allowlist.toml"
ANTHROPIC: Final = frozenset({"api.anthropic.com", "claude.ai", "platform.claude.com"})
MARKED_PATH: Final = "/v1/messages?key=PATH-MARKER-91c2"


def test_the_reviewed_list_is_anthropic_only_with_a_reason_and_source_each() -> None:
    assert egress_proxy.load_allowlist(ALLOWLIST) == ANTHROPIC
    entries = tomllib.loads(ALLOWLIST.read_text())["host"]
    for entry in entries:
        assert entry["source"].startswith("https://code.claude.com/docs/en/network-config")
        assert entry["name"].endswith(("anthropic.com", "claude.ai", "claude.com"))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[[host]]\nname = 'API.anthropic.com'\nwhy = 'a reason here'\nsource = 'https://x.example'\n",
        "[[host]]\nname = '*.anthropic.com'\nwhy = 'a reason here'\nsource = 'https://x.example'\n",
        "[[host]]\nname = '203.0.113.7'\nwhy = 'a reason here'\nsource = 'https://x.example'\n",
        "[[host]]\nname = 'claude.ai'\nsource = 'https://x.example'\n",
        "[[host]]\nname = 'claude.ai'\nwhy = 'a reason here'\nsource = 'x'\n",
        "[[host]]\nname = 'claude.ai'\nwhy = 'a reason here'\nsource = 'https://x.example'\n"
        "port = 80\n",
        "allow_all = true\n",
    ],
)
def test_a_list_that_is_not_plain_reviewed_hosts_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "allowlist.toml"
    path.write_text(text)
    with pytest.raises(ValueError, match=r"."):
        egress_proxy.load_allowlist(path)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"CONNECT api.anthropic.com:443 HTTP/1.1", ("api.anthropic.com", "")),
        (b"CONNECT API.Anthropic.com:443 HTTP/1.1", ("api.anthropic.com", "")),
        (b"CONNECT api.anthropic.com:80 HTTP/1.1", ("api.anthropic.com", "port")),
        (b"CONNECT 203.0.113.7:443 HTTP/1.1", (None, "host")),
        (b"CONNECT [2001:db8::1]:443 HTTP/1.1", (None, "host")),
        (b"GET http://api.anthropic.com/v1 HTTP/1.1", (None, "method")),
        (b"CONNECT api.anthropic.com HTTP/1.1", (None, "host")),
        (b"garbage", (None, "malformed")),
    ],
)
def test_the_request_line(line: bytes, expected: tuple[str | None, str]) -> None:
    assert egress_proxy.target(line) == expected


@pytest.mark.parametrize(
    ("addresses", "ok"),
    [
        (["160.79.104.10"], True),
        (["2607:6bc0::10"], True),
        (["10.0.0.5"], False),
        (["160.79.104.10", "172.16.0.10"], False),
        (["127.0.0.1"], False),
        (["169.254.169.254"], False),
        (["::ffff:10.0.0.1"], False),
        (["100.64.0.1"], False),
        ([], False),
    ],
)
def test_only_public_addresses(addresses: list[str], ok: bool) -> None:
    assert egress_proxy.public(addresses) is ok


async def _upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    data = await reader.read(1024)
    writer.write(b"ECHO:" + data)
    await writer.drain()
    writer.close()


@pytest.fixture
async def proxy(capsys: pytest.CaptureFixture[str]) -> AsyncIterator[tuple[int, list[str]]]:
    upstream = await asyncio.start_server(_upstream, "127.0.0.1", 0)
    resolved: list[str] = []

    def resolver(host: str) -> Sequence[str]:
        resolved.append(host)
        return ["10.0.0.1"] if host == "claude.ai" else ["127.0.0.1"]

    instance = egress_proxy.Proxy(
        ANTHROPIC,
        resolver=resolver,
        port=upstream.sockets[0].getsockname()[1],
        allowed_addresses=lambda a: list(a) == ["127.0.0.1"],
    )
    server = await asyncio.start_server(instance.handle, "127.0.0.1", 0)
    async with upstream, server:
        yield server.sockets[0].getsockname()[1], resolved
    del capsys


async def _ask(port: int, head: bytes, then: bytes = b"") -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(head)
    await writer.drain()
    answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    if then and answer.startswith(b"HTTP/1.1 200"):
        writer.write(then)
        await writer.drain()
        answer += await asyncio.wait_for(reader.read(), 10)
    writer.close()
    return answer


def _logged(capsys: pytest.CaptureFixture[str]) -> list[dict[str, object]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


async def test_an_allowed_host_is_tunnelled_and_logged_by_counts_only(
    proxy: tuple[int, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    port, _ = proxy
    payload = f"GET {MARKED_PATH} HTTP/1.1\r\nauthorization: Bearer TOKEN-MARKER\r\n\r\n".encode()
    answer = await _ask(port, b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: x\r\n\r\n", payload)
    assert answer.startswith(b"HTTP/1.1 200 Connection established\r\n\r\nECHO:")
    await asyncio.sleep(0.05)
    [entry] = [e for e in _logged(capsys) if e["event"] == "tunnel"]
    assert set(entry) == {"event", "host", "sent", "received", "seconds"}
    assert (entry["host"], entry["sent"]) == ("api.anthropic.com", len(payload))
    assert entry["received"] == len(payload) + 5


@pytest.mark.parametrize(
    ("head", "host", "reason"),
    [
        (b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", "example.com", "not_allowed"),
        (b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n", "pypi.org", "not_allowed"),
        (
            b"CONNECT api.anthropic.com.evil.example:443 HTTP/1.1\r\n\r\n",
            "api.anthropic.com.evil.example",
            "not_allowed",
        ),
        (b"CONNECT api.anthropic.com:22 HTTP/1.1\r\n\r\n", "api.anthropic.com", "port"),
        (
            f"GET http://api.anthropic.com{MARKED_PATH} HTTP/1.1\r\n\r\n".encode(),
            "invalid",
            "method",
        ),
        (b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n", "claude.ai", "not_public"),
        (b"CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n", "invalid", "host"),
    ],
)
async def test_everything_else_is_refused(
    proxy: tuple[int, list[str]],
    capsys: pytest.CaptureFixture[str],
    head: bytes,
    host: str,
    reason: str,
) -> None:
    port, _ = proxy
    answer = await _ask(port, head, b"x")
    assert answer.startswith(b"HTTP/1.1 403")
    entries = _logged(capsys)
    assert entries == [{"event": "refused", "host": host, "reason": reason}]
    assert "MARKER" not in json.dumps(entries)


async def test_a_host_not_on_the_list_is_never_even_resolved(
    proxy: tuple[int, list[str]],
) -> None:
    port, resolved = proxy
    await _ask(port, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert resolved == []


OVERLAY: Final = yaml.safe_load((EGRESS / "compose.yml").read_text())
BASE: Final = yaml.safe_load((ROOT / "infra" / "docker-compose.yml").read_text())


def test_the_overlay_adds_one_way_out_through_the_proxy_only() -> None:
    services = OVERLAY["services"]
    assert set(services) == {"egress", "editor", "api"}
    assert OVERLAY["networks"]["editor-egress"] == {"internal": True}
    assert services["egress"]["networks"] == ["editor-egress", "egress-out"]
    assert services["editor"]["networks"] == ["editor", "editor-egress"]
    assert "networks" not in services["api"]
    new_networks = {"editor-egress", "egress-out"}
    for name, service in BASE["services"].items():
        assert not new_networks & set(service.get("networks", [])), name
    egress = services["egress"]
    assert (egress["read_only"], egress["cap_drop"], egress["pull_policy"]) == (
        True,
        ["ALL"],
        "never",
    )
    assert egress["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in egress
    assert services["editor"]["environment"]["HTTPS_PROXY"] == "http://egress:3128"
    assert services["editor"]["environment"]["KNOTS_EDITOR_AI_ASSISTANT"] == "on"


def test_without_the_overlay_the_switch_is_off_and_there_is_no_route() -> None:
    editor = BASE["services"]["editor"]
    assert editor["environment"]["KNOTS_EDITOR_AI_ASSISTANT"] == "off"
    assert editor["networks"] == ["editor"]
    assert "egress" not in BASE["services"]
    assert "HTTPS_PROXY" not in editor["environment"]


def test_the_image_is_pinned_offline_and_in_the_sbom(tmp_path: Path) -> None:
    dockerfile = (EGRESS / "Dockerfile").read_text()
    bases = {line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ")}
    editor_inputs = tomllib.loads((ROOT / "infra" / "editor" / "inputs.toml").read_text())
    assert bases == {egress_proxy.BASE_IMAGE} == {editor_inputs["base"]["image"]}
    assert "pip" not in dockerfile
    assert "apt" not in dockerfile
    assert "--network=none" in (EGRESS / "build.sh").read_text()
    out = tmp_path / "sbom.json"
    assert egress_proxy.main(["sbom", str(out), "vibesoar-editor-egress:test"]) == 0
    document = json.loads(out.read_text())
    assert document["bomFormat"] == "CycloneDX"
    names = {c["name"] for c in document["components"]}
    assert {
        "python",
        "infra/editor/egress/egress_proxy.py",
        "infra/editor/egress/allowlist.toml",
    } <= names
