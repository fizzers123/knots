"""The OpenBao bootstrap of the demo (``openbao_bootstrap.py``) against a fake OpenBao.

The fake keeps what the bootstrap touches: health, AppRole login, KV v2 versions, the
worker role's role id and secret ids, token revocation, and the two policies of
``knots-worker.hcl`` and ``knots-seeder.hcl`` (read from the files, so a change there is
tested here). No container: step B of FT-060 runs the real OpenBao."""

import json
import re
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest
from openbao_bootstrap import BootstrapError, connector_tokens, main

OPENBAO_DIR = Path(__file__).resolve().parents[1]
WORKER_ROLE_ID = "worker-role-id-0001"
SEEDER_SECRET = "seeder-secret-id-0001"  # noqa: S105 - a test value of the fake
TOKENS = {
    "fortigate/api-token": "fortigate-token-value-0001",
    "defender-endpoint/api-token": "defender-token-value-0001",
    "mock-world/scenario-token": "scenario-token-value-0001",
    "layers/conformance-report-hmac-key": "report-key-value-0001",
    "audit/checkpoint-hmac-key": "checkpoint-key-value-0001",
}


def _policy(name: str) -> dict[str, set[str]]:
    text = (OPENBAO_DIR / f"{name}.hcl").read_text(encoding="utf-8")
    rules = re.findall(r'path "([^"]+)" \{\s*capabilities = \[([^\]]*)\]', text)
    return {path: set(re.findall(r'"([a-z]+)"', caps)) for path, caps in rules}


def _allows(policy: dict[str, set[str]], path: str, capability: str) -> bool:
    for rule, caps in policy.items():
        matches = path.startswith(rule[:-1]) if rule.endswith("*") else path == rule
        if matches and capability in caps:
            return True
    return False


@dataclass
class FakeBao:
    health: list[int] = field(default_factory=lambda: [200])
    """Answers of sys/health in turn; the last one repeats."""
    kv: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    worker_secret_ids: set[str] = field(default_factory=set)
    tokens: dict[str, str] = field(default_factory=dict)
    """token -> role"""
    revoked: list[str] = field(default_factory=list)
    destroyed: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    seeder_refusals: int = 0
    """Seeder logins refused before the role exists."""
    policies: dict[str, dict[str, set[str]]] = field(
        default_factory=lambda: {
            "knots-worker": _policy("knots-worker"),
            "knots-seeder": _policy("knots-seeder"),
        }
    )

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1/")
        method = request.method
        self.calls.append(f"{method} {path}")
        body = json.loads(request.content) if request.content else {}
        if path == "sys/health":
            status = self.health.pop(0) if len(self.health) > 1 else self.health[0]
            sealed = status == 503
            return httpx.Response(status, json={"initialized": status != 501, "sealed": sealed})
        if path == "auth/approle/login":
            return self._login(body)
        role = self._role(request)
        if role is None:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        policy = self.policies[role]
        if path == "auth/token/revoke-self":
            token = request.headers["X-Vault-Token"]
            self.tokens.pop(token)
            self.revoked.append(role)
            return httpx.Response(204)
        capability = {"GET": "read", "POST": "update"}[method]
        if method == "POST" and path.startswith("secret/data/") and path not in self.kv:
            capability = "create"
        if not _allows(policy, path, capability):
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path.startswith("secret/data/"):
            if method == "GET":
                if path not in self.kv:
                    return httpx.Response(404, json={"errors": []})
                return httpx.Response(200, json={"data": {"data": self.kv[path][-1]}})
            self.kv.setdefault(path, []).append(dict(body["data"]))
            return httpx.Response(200, json={"data": {"version": len(self.kv[path])}})
        if path == "auth/approle/role/knots-worker/role-id":
            return httpx.Response(200, json={"data": {"role_id": WORKER_ROLE_ID}})
        if path == "auth/approle/role/knots-worker/secret-id":
            issued = f"worker-secret-{secrets.token_hex(8)}"
            self.worker_secret_ids.add(issued)
            return httpx.Response(200, json={"data": {"secret_id": issued}})
        if path == "auth/approle/role/knots-worker/secret-id/destroy":
            self.worker_secret_ids.discard(body["secret_id"])
            self.destroyed.append(body["secret_id"])
            return httpx.Response(204)
        return httpx.Response(404, json={"errors": ["no handler"]})

    def _login(self, body: dict[str, str]) -> httpx.Response:
        if body == {"role_id": "knots-seeder", "secret_id": SEEDER_SECRET}:
            if self.seeder_refusals > 0:
                self.seeder_refusals -= 1
                return httpx.Response(400, json={"errors": ["invalid role or secret ID"]})
            role = "knots-seeder"
        elif body["role_id"] == WORKER_ROLE_ID and body["secret_id"] in self.worker_secret_ids:
            role = "knots-worker"
        else:
            return httpx.Response(400, json={"errors": ["invalid role or secret ID"]})
        token = f"hvs.{secrets.token_hex(12)}"
        self.tokens[token] = role
        return httpx.Response(200, json={"auth": {"client_token": token}})

    def _role(self, request: httpx.Request) -> str | None:
        return self.tokens.get(request.headers.get("X-Vault-Token", ""))


@dataclass
class Setup:
    bao: FakeBao
    dev_secrets: Path
    seeder_file: Path
    approle: Path

    def run(self, *extra: str) -> int:
        argv = [
            "--addr",
            "http://openbao:8200",
            "--dev-secrets",
            str(self.dev_secrets),
            "--seeder-secret-id-file",
            str(self.seeder_file),
            "--approle-dir",
            str(self.approle),
            "--wait-seconds",
            "0",
            *extra,
        ]
        return main(argv, transport=httpx.MockTransport(self.bao.handle))


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    dev_secrets = tmp_path / "dev-secrets.json"
    dev_secrets.write_text(json.dumps(TOKENS), encoding="utf-8")
    seeder_file = tmp_path / "seeder" / "secret-id"
    seeder_file.parent.mkdir()
    seeder_file.write_text(SEEDER_SECRET + "\n", encoding="utf-8")
    return Setup(FakeBao(), dev_secrets, seeder_file, tmp_path / "approle")


def _no_value_in(text: str, bao: FakeBao) -> None:
    for value in [*TOKENS.values(), SEEDER_SECRET, WORKER_ROLE_ID, *bao.worker_secret_ids]:
        assert value not in text
    assert "hvs." not in text


def test_a_fresh_store_gets_the_connector_tokens_and_the_worker_its_files(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    assert setup.run() == 0
    bao = setup.bao
    assert bao.kv == {
        "secret/data/knots/defender-endpoint": [{"api-token": "defender-token-value-0001"}],
        "secret/data/knots/fortigate": [{"api-token": "fortigate-token-value-0001"}],
    }, "only <connector id>/api-token, never the scenario token or a signing key"
    role_id = setup.approle / "role-id"
    secret_id = setup.approle / "secret-id"
    assert role_id.read_text(encoding="utf-8") == WORKER_ROLE_ID
    assert secret_id.read_text(encoding="utf-8") in bao.worker_secret_ids
    for path in (role_id, secret_id):
        assert stat.S_IMODE(path.stat().st_mode) == 0o400, path
    assert stat.S_IMODE(setup.approle.stat().st_mode) == 0o700
    assert bao.tokens == {}, "every token it took is revoked"
    seeder_and_grant_check_tokens = ["knots-seeder", "knots-worker"]
    assert sorted(bao.revoked) == seeder_and_grant_check_tokens
    out = capsys.readouterr()
    assert "connector tokens: 2 connectors, 2 written, 0 unchanged" in out.out
    assert "worker approle: new secret id issued" in out.out
    assert "worker grant: read allowed, write refused" in out.out
    _no_value_in(out.out + out.err, bao)


def test_a_second_run_changes_nothing(setup: Setup, capsys: pytest.CaptureFixture[str]) -> None:
    assert setup.run() == 0
    first = (setup.approle / "secret-id").read_text(encoding="utf-8")
    versions = {path: len(v) for path, v in setup.bao.kv.items()}
    assert setup.run() == 0
    assert {path: len(v) for path, v in setup.bao.kv.items()} == versions, "no new versions"
    assert (setup.approle / "secret-id").read_text(encoding="utf-8") == first
    assert setup.bao.worker_secret_ids == {first}
    assert "2 connectors, 0 written, 2 unchanged" in capsys.readouterr().out


def test_a_changed_token_becomes_a_new_version_of_its_connector_only(setup: Setup) -> None:
    assert setup.run() == 0
    rotated = {**TOKENS, "fortigate/api-token": "fortigate-token-value-0002"}
    setup.dev_secrets.write_text(json.dumps(rotated), encoding="utf-8")
    assert setup.run() == 0
    assert setup.bao.kv["secret/data/knots/fortigate"] == [
        {"api-token": "fortigate-token-value-0001"},
        {"api-token": "fortigate-token-value-0002"},
    ]
    assert len(setup.bao.kv["secret/data/knots/defender-endpoint"]) == 1


def test_rotating_the_secret_id_destroys_the_old_one(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    assert setup.run() == 0
    old = (setup.approle / "secret-id").read_text(encoding="utf-8")
    assert setup.run("--rotate-secret-id") == 0
    new = (setup.approle / "secret-id").read_text(encoding="utf-8")
    assert new != old
    assert setup.bao.destroyed == [old]
    assert setup.bao.worker_secret_ids == {new}
    assert "new secret id issued, old one destroyed" in capsys.readouterr().out


def test_a_secret_id_that_no_longer_logs_in_is_replaced(setup: Setup) -> None:
    assert setup.run() == 0
    revoke_in_openbao_as_an_operator_would = setup.bao.worker_secret_ids.clear
    revoke_in_openbao_as_an_operator_would()
    assert setup.run() == 0
    assert (setup.approle / "secret-id").read_text(encoding="utf-8") in (
        setup.bao.worker_secret_ids
    )


def test_it_waits_until_openbao_is_active(setup: Setup) -> None:
    setup.bao.health = [503, 503, 200]
    refusals_while_self_initialisation_creates_the_role = 2
    setup.bao.seeder_refusals = refusals_while_self_initialisation_creates_the_role
    sleeps: list[float] = []
    from openbao_bootstrap import OpenBao, Options, run

    with httpx.Client(
        base_url="http://openbao:8200", transport=httpx.MockTransport(setup.bao.handle)
    ) as client:
        run(
            OpenBao(client),
            Options(setup.dev_secrets, setup.seeder_file, setup.approle, wait_seconds=60),
            say=lambda _line: None,
            sleep=sleeps.append,
            clock=lambda: 0.0,
        )
    assert sleeps == [1.0, 1.0, 1.0, 1.0]


def test_an_openbao_that_stays_sealed_fails_with_its_state(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    setup.bao.health = [503]
    assert setup.run() == 1
    assert "not active after 0 s (sealed)" in capsys.readouterr().err
    assert setup.bao.kv == {}


def test_a_refused_seeder_points_at_the_self_initialisation(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    setup.seeder_file.write_text("another-secret-id", encoding="utf-8")
    assert setup.run() == 1
    err = capsys.readouterr().err
    assert "seeder login: refused (HTTP 400)" in err
    assert "self-initialisation" in err
    assert not setup.approle.exists()


def test_a_worker_grant_that_can_write_fails_the_bootstrap(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    setup.bao.policies["knots-worker"] = {"secret/data/knots/*": {"read", "create", "update"}}
    assert setup.run() == 1
    assert "a write answered HTTP 200, not 403" in capsys.readouterr().err
    assert setup.bao.tokens == {}, "the tokens are revoked on failure too"


def test_a_dev_file_without_connector_tokens_fails_without_its_content(
    setup: Setup, capsys: pytest.CaptureFixture[str]
) -> None:
    setup.dev_secrets.write_text(json.dumps({"audit/checkpoint-hmac-key": "k" * 20}))
    assert setup.run() == 1
    assert "holds no connector token" in capsys.readouterr().err
    setup.dev_secrets.write_text("not json " + "k" * 20)
    assert setup.run() == 1
    err = capsys.readouterr().err
    assert "must be a readable JSON object" in err
    assert "k" * 20 not in err


def test_only_well_formed_connector_ids_are_seeded() -> None:
    assert connector_tokens(
        {
            "fortigate/api-token": "a",
            "Upper/api-token": "b",
            "../x/api-token": "c",
            "a/b/api-token": "d",
            "-lead/api-token": "e",
            "empty/api-token": "",
            "cyberark/password": "f",
        }
    ) == {"fortigate": "a"}


def test_a_bad_owner_is_refused() -> None:
    from openbao_bootstrap import _owner

    assert _owner("10001:10001") == (10001, 10001)
    assert _owner(None) is None
    with pytest.raises(BootstrapError):
        _owner("knots")
