"""FT-060: the Vault-API mock, the fake Key Vault and its Entra ID, and seeding them."""

import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from vibesoar_connector_sdk.secret_stores import (
    AzureKeyVaultSecretsProvider,
    VaultKvSecretsProvider,
)
from vibesoar_connectors_mock import ensure_dev_secrets, mock_token_refs
from vibesoar_connectors_mock.secret_stores import (
    VAULT_SCOPE,
    FakeEntraTokenIssuer,
    FakeKeyVault,
    FakeVault,
    PrefixRouter,
    VaultFault,
    VaultPolicy,
)
from vibesoar_connectors_mock.secret_stores.seed import (
    SeedError,
    group_for_vault,
    main,
    seed_key_vault,
    seed_vault,
)

TENANT = "00000000-0000-4000-8000-00000000c0de"
CLIENT = "11111111-1111-4111-8111-11111111c0de"
SEEDER = "33333333-3333-4333-8333-33333333c0de"
BASE = "http://127.0.0.1:8010"


def client(app: PrefixRouter | FakeVault) -> httpx.AsyncClient:
    asgi = app.app if isinstance(app, FakeVault) else app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=BASE)


async def test_vault_health_and_sealed() -> None:
    vault = FakeVault()
    async with client(vault) as http:
        assert (await http.get("/v1/sys/health")).json()["sealed"] is False
        vault.fault = VaultFault.SEALED
        sealed = await http.get("/v1/sys/health")
        assert sealed.status_code == 503
        login = await http.post("/v1/auth/approle/login", json={"role_id": "x", "secret_id": "y"})
        assert login.status_code == 503
        assert login.json() == {"errors": ["Vault is sealed"]}


async def test_vault_answers_like_vault() -> None:
    vault = FakeVault()
    role_id, secret_id = vault.add_approle("r", (VaultPolicy("secret/data/knots/*"),))
    vault.put("knots/fortigate", {"api-token": "fake-token-0123456789"})
    async with client(vault) as http:
        wrong = await http.post(
            "/v1/auth/approle/login", json={"role_id": role_id, "secret_id": "nope"}
        )
        assert (wrong.status_code, wrong.json()) == (400, {"errors": ["invalid role or secret ID"]})
        login = await http.post(
            "/v1/auth/approle/login", json={"role_id": role_id, "secret_id": secret_id}
        )
        auth = login.json()["auth"]
        assert auth["renewable"] is True
        assert auth["lease_duration"] == 3600
        token = {"X-Vault-Token": auth["client_token"]}

        no_token = await http.get("/v1/secret/data/knots/fortigate")
        assert (no_token.status_code, no_token.json()) == (403, {"errors": ["permission denied"]})
        read = await http.get("/v1/secret/data/knots/fortigate", headers=token)
        assert read.json()["data"]["data"] == {"api-token": "fake-token-0123456789"}
        assert read.json()["data"]["metadata"]["version"] == 1
        missing = await http.get("/v1/secret/data/knots/nothing", headers=token)
        assert (missing.status_code, missing.json()) == (404, {"errors": []})
        outside = await http.get("/v1/secret/data/other/x", headers=token)
        assert outside.status_code == 403
        write_with_a_read_only_role = await http.post(
            "/v1/secret/data/knots/fortigate", json={"data": {"a": "b"}}, headers=token
        )
        assert write_with_a_read_only_role.status_code == 403
        renew = await http.post("/v1/auth/token/renew-self", headers=token, json={})
        assert renew.json()["auth"]["client_token"] == auth["client_token"]
    assert vault.counters.logins == 1
    assert vault.counters.renewals == 1


async def test_vault_mounts_below_a_prefix() -> None:
    vault = FakeVault()
    router = PrefixRouter({"/vault": vault.app})
    async with client(router) as http:
        assert (await http.get("/vault/v1/sys/health")).status_code == 200
        assert (await http.get("/v1/sys/health")).status_code == 404
        assert (await http.get("/vaultx/v1/sys/health")).status_code == 404


def key_vault() -> tuple[FakeEntraTokenIssuer, FakeKeyVault, PrefixRouter, str]:
    issuer = FakeEntraTokenIssuer()
    secret = issuer.add_client(TENANT, CLIENT)
    vault = FakeKeyVault(issuer, TENANT)
    vault.grant(CLIENT)
    return issuer, vault, PrefixRouter({"/entra": issuer.app, "/keyvault": vault.app}), secret


def form(secret: str, **overrides: str) -> dict[str, str]:
    values = {
        "grant_type": "client_credentials",
        "client_id": CLIENT,
        "client_secret": secret,
        "scope": VAULT_SCOPE,
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize(
    ("tenant", "overrides", "status", "error"),
    [
        ("44444444-4444-4444-8444-44444444c0de", {}, 400, "invalid_request"),
        (TENANT, {"grant_type": "password"}, 400, "unsupported_grant_type"),
        (TENANT, {"client_id": SEEDER}, 400, "unauthorized_client"),
        (TENANT, {"client_secret": "fake-wrong-secret"}, 401, "invalid_client"),
        (TENANT, {"scope": "https://graph.microsoft.com/.default"}, 400, "invalid_scope"),
    ],
)
async def test_entra_refuses_like_entra(
    tenant: str, overrides: dict[str, str], status: int, error: str
) -> None:
    _, _, router, secret = key_vault()
    async with client(router) as http:
        answer = await http.post(
            f"/entra/{tenant}/oauth2/v2.0/token", data=form(secret, **overrides)
        )
    assert answer.status_code == status
    assert answer.json()["error"] == error
    assert answer.json()["error_description"].startswith("AADSTS")


async def test_key_vault_answers_like_key_vault() -> None:
    issuer, vault, router, secret = key_vault()
    first = vault.set_secret("fortigate--api-token", "fake-token-v1-0123456789")
    vault.set_secret("fortigate--api-token", "fake-token-v2-0123456789")
    async with client(router) as http:
        anonymous = await http.get("/keyvault/secrets/fortigate--api-token?api-version=7.4")
        assert anonymous.status_code == 401
        assert 'resource="https://vault.azure.net"' in anonymous.headers["www-authenticate"]
        issued = await http.post(f"/entra/{TENANT}/oauth2/v2.0/token", data=form(secret))
        assert issued.json()["token_type"] == "Bearer"  # noqa: S105 - a scheme
        bearer = {"Authorization": f"Bearer {issued.json()['access_token']}"}

        no_version = await http.get("/keyvault/secrets/fortigate--api-token", headers=bearer)
        assert no_version.json()["error"]["code"] == "BadParameter"
        current = await http.get(
            "/keyvault/secrets/fortigate--api-token?api-version=7.4", headers=bearer
        )
        assert current.json()["value"] == "fake-token-v2-0123456789"
        assert current.json()["attributes"]["enabled"] is True
        old = await http.get(
            f"/keyvault/secrets/fortigate--api-token/{first}?api-version=7.4", headers=bearer
        )
        assert old.json()["value"] == "fake-token-v1-0123456789"
        missing = await http.get("/keyvault/secrets/nothing?api-version=7.4", headers=bearer)
        assert (missing.status_code, missing.json()["error"]["code"]) == (404, "SecretNotFound")
        put = await http.put(
            "/keyvault/secrets/x?api-version=7.4", json={"value": "v"}, headers=bearer
        )
        assert put.status_code == 403
        assert put.json()["error"]["innererror"]["code"] == "AccessDenied"
    assert issuer.issued == 1


def test_vault_seeding_groups_keys_per_connector_path() -> None:
    grouped = group_for_vault(
        {"fortigate/api-token": "a", "fortigate/client-secret": "b", "x": "skipped"}, "knots"
    )
    assert grouped == {"knots/fortigate": {"api-token": "a", "client-secret": "b"}}


async def test_the_demo_tokens_seeded_into_vault_are_what_the_provider_reads(
    tmp_path: Path,
) -> None:
    dev = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(dev)
    values: dict[str, str] = json.loads(dev.read_text())
    vault = FakeVault()
    seeder = vault.create_token((VaultPolicy("secret/data/knots/*", frozenset({"create"})),))
    role_id, secret_id = vault.add_approle("knots-worker", (VaultPolicy("secret/data/knots/*"),))
    transport = httpx.ASGITransport(app=vault.app)

    paths = await seed_vault(
        values, addr="http://127.0.0.1:8200", token=SecretStr(seeder), transport=transport
    )
    assert len(paths) == len(mock_token_refs())

    (tmp_path / "role-id").write_text(role_id)
    (tmp_path / "secret-id").write_text(secret_id)
    provider = VaultKvSecretsProvider(
        "http://127.0.0.1:8200",
        role_id_file=tmp_path / "role-id",
        secret_id_file=tmp_path / "secret-id",
        transport=transport,
    )
    for reference in mock_token_refs():
        assert (await provider.get(reference)).get_secret_value() == values[reference]

    reader = vault.create_token((VaultPolicy("secret/data/knots/*"),))
    with pytest.raises(SeedError, match=r"refused \(HTTP 403\)") as refused:
        await seed_vault(values, addr=BASE, token=SecretStr(reader), transport=transport)
    assert all(v not in str(refused.value) for v in values.values())


async def test_the_demo_tokens_seeded_into_key_vault_are_what_the_provider_reads(
    tmp_path: Path,
) -> None:
    dev = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(dev)
    values: dict[str, str] = json.loads(dev.read_text())
    issuer, vault, router, secret = key_vault()
    seeder_secret = issuer.add_client(TENANT, SEEDER)
    vault.grant(SEEDER, frozenset({"set"}))
    transport = httpx.ASGITransport(app=router)
    async with client(router) as http:
        issued = await http.post(
            f"/entra/{TENANT}/oauth2/v2.0/token",
            data=form(seeder_secret, client_id=SEEDER),
        )
    names = await seed_key_vault(
        values,
        vault_url=f"{BASE}/keyvault",
        access_token=SecretStr(issued.json()["access_token"]),
        transport=transport,
    )
    assert len(names) == len(mock_token_refs())

    (tmp_path / "client-secret").write_text(secret)
    provider = AzureKeyVaultSecretsProvider(
        f"{BASE}/keyvault",
        tenant_id=TENANT,
        client_id=CLIENT,
        client_secret_file=tmp_path / "client-secret",
        authority_url=f"{BASE}/entra",
        transport=transport,
    )
    for reference in mock_token_refs():
        assert (await provider.get(reference)).get_secret_value() == values[reference]


def test_the_seed_command_never_prints_a_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "dev-secrets.json"
    broken.write_text('{"a/b": "fake-never-printed-0123", ')
    token = tmp_path / "token"
    token.write_text("fake-seed-token-0123456789")
    code = main(["vault", "--from", str(broken), "--addr", BASE, "--token-file", str(token)])
    out = capsys.readouterr()
    assert code == 1
    assert "JSON object" in out.err
    assert "fake-never-printed" not in out.out + out.err
    assert "fake-seed-token" not in out.out + out.err
