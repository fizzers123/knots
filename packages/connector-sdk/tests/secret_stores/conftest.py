"""The secret store mocks of ``vibesoar_connectors_mock`` behind the providers (FT-060).

Every value is an obviously fake, random test string. The clock is the providers' and the
mocks' monotonic clock, driven by the tests.
"""

import secrets
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk.secret_stores import (
    AzureKeyVaultSecretsProvider,
    RemotePolicy,
    VaultKvSecretsProvider,
)
from vibesoar_connectors_mock.secret_stores import (
    FakeEntraTokenIssuer,
    FakeKeyVault,
    FakeVault,
    PrefixRouter,
    VaultPolicy,
)

VAULT_ADDR = "http://127.0.0.1:8200"
WORLD = "http://127.0.0.1:8010"
TENANT = "00000000-0000-4000-8000-00000000c0de"
CLIENT = "11111111-1111-4111-8111-11111111c0de"
TOKEN_TTL = 600
TOKEN_MAX_TTL = 1500


@dataclass
class Clock:
    now: float = 10_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def fake(label: str) -> str:
    return f"fake-{label}-{secrets.token_hex(12)}"


def write(path: Path, text: str) -> Path:
    path.write_text(f"{text}\n", encoding="utf-8")
    path.chmod(0o600)
    return path


@dataclass
class VaultWorld:
    vault: FakeVault
    clock: Clock
    role_id_file: Path
    secret_id_file: Path
    values: dict[str, str]
    credentials: list[str] = field(default_factory=list)

    def provider(
        self, *, cache_seconds: float = 60.0, timeout: float = 2.0
    ) -> VaultKvSecretsProvider:
        return VaultKvSecretsProvider(
            VAULT_ADDR,
            role_id_file=self.role_id_file,
            secret_id_file=self.secret_id_file,
            policy=RemotePolicy(
                timeout_seconds=timeout,
                connect_timeout_seconds=timeout,
                cache_seconds=cache_seconds,
            ),
            transport=httpx.ASGITransport(app=self.vault.app),
            clock=self.clock,
        )


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def vault_world(tmp_path: Path, clock: Clock) -> VaultWorld:
    vault = FakeVault(clock=clock, hang_seconds=5.0)
    role_id, secret_id = vault.add_approle(
        "knots-worker",
        (
            VaultPolicy("secret/data/knots/fortigate"),
            VaultPolicy("secret/data/knots/defender-endpoint"),
        ),
        token_ttl=TOKEN_TTL,
        token_max_ttl=TOKEN_MAX_TTL,
    )
    values = {
        "fortigate/api-token": fake("fortigate-token"),
        "defender-endpoint/client-secret": fake("defender-secret"),
        "cyberark/api-token": fake("cyberark-token"),
    }
    vault.put("knots/fortigate", {"api-token": values["fortigate/api-token"]})
    vault.put(
        "knots/defender-endpoint",
        {"client-secret": values["defender-endpoint/client-secret"]},
    )
    path_the_approle_is_not_granted = "knots/cyberark"
    vault.put(path_the_approle_is_not_granted, {"api-token": values["cyberark/api-token"]})
    return VaultWorld(
        vault,
        clock,
        write(tmp_path / "role-id", role_id),
        write(tmp_path / "secret-id", secret_id),
        values,
        [role_id, secret_id],
    )


@dataclass
class KeyVaultWorld:
    issuer: FakeEntraTokenIssuer
    vault: FakeKeyVault
    clock: Clock
    client_secret_file: Path
    values: dict[str, str]
    client_secret: str

    def provider(
        self, *, cache_seconds: float = 60.0, timeout: float = 2.0
    ) -> AzureKeyVaultSecretsProvider:
        app = PrefixRouter({"/entra": self.issuer.app, "/keyvault": self.vault.app})
        return AzureKeyVaultSecretsProvider(
            f"{WORLD}/keyvault",
            tenant_id=TENANT,
            client_id=CLIENT,
            client_secret_file=self.client_secret_file,
            authority_url=f"{WORLD}/entra",
            policy=RemotePolicy(
                timeout_seconds=timeout,
                connect_timeout_seconds=timeout,
                cache_seconds=cache_seconds,
            ),
            transport=httpx.ASGITransport(app=app),
            clock=self.clock,
        )


@pytest.fixture
def key_vault_world(tmp_path: Path, clock: Clock) -> KeyVaultWorld:
    issuer = FakeEntraTokenIssuer(clock=clock, token_lifetime=3599)
    client_secret = issuer.add_client(TENANT, CLIENT)
    vault = FakeKeyVault(issuer, TENANT, hang_seconds=5.0)
    vault.grant(CLIENT)
    values = {
        "fortigate/api-token": fake("fortigate-token"),
        "defender-endpoint/client-secret": fake("defender-secret"),
    }
    vault.set_secret("fortigate--api-token", values["fortigate/api-token"])
    vault.set_secret("defender-endpoint--client-secret", values["defender-endpoint/client-secret"])
    return KeyVaultWorld(
        issuer,
        vault,
        clock,
        write(tmp_path / "client-secret", client_secret),
        values,
        client_secret,
    )
