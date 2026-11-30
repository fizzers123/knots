"""The compiled value of a ``connectors`` version: the instances and the step providers.

``CompiledConnectors.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/policy/tests/golden/connectors-2026-11.json``) compares byte for byte. The
value holds secret **references** only (CON1): the stored version, the evidence bundle and
the structural diff never carry a credential, because the document never could.

The lookups: :meth:`CompiledConnectors.instance` (where a product runs; the worker turns it
into a ``ConnectorInstance`` with the deployment's endpoints) and
:meth:`CompiledConnectors.provider_for` (who provides a capability's step).
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Literal, Self

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, Step
from vibesoar_policy.config.connectors.vocabulary import BUILTIN, SCHEMA_VERSION


@dataclass(frozen=True)
class Endpoint:
    """A deployment endpoint (``deployment``) or a literal ``https`` URL (``url``)."""

    deployment: str | None = None
    url: str | None = None

    @property
    def label(self) -> str:
        """``deployment:mock-world`` or the URL without its scheme: never a record value."""
        if self.deployment is not None:
            return f"deployment:{self.deployment}"
        return (self.url or "").removeprefix("https://").rstrip("/")


@dataclass(frozen=True)
class OAuth:
    client_id: str
    token_path: str | None = None
    token_url: str | None = None
    scope: str | None = None
    grant_encoding: Literal["form", "json"] = "form"
    """``form`` or ``json`` (``OAuthClient.grant_encoding``)."""


def _frozen[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    return MappingProxyType(dict(value))


@dataclass(frozen=True)
class Instance:
    connector_id: str
    endpoint: Endpoint
    tenant: str
    secret_refs: Mapping[str, str]
    oauth: OAuth | None = None
    attributes: Mapping[str, str] = field(default_factory=dict)
    enabled: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "secret_refs", _frozen(self.secret_refs))
        object.__setattr__(self, "attributes", _frozen(self.attributes))

    def __repr__(self) -> str:
        """Id and state only: secret references and attributes never reach a log line."""
        return f"Instance({self.connector_id!r}, enabled={self.enabled})"

    __str__ = __repr__


@dataclass(frozen=True)
class CompiledConnectors:
    instances: Mapping[str, Instance]
    providers: Mapping[Capability, Mapping[Step, str]]

    def __post_init__(self) -> None:
        object.__setattr__(self, "instances", _frozen(self.instances))
        object.__setattr__(
            self, "providers", _frozen({c: _frozen(m) for c, m in self.providers.items()})
        )

    def __repr__(self) -> str:
        return f"CompiledConnectors(instances={len(self.instances)})"

    def instance(self, connector_id: str) -> Instance | None:
        """Where ``connector_id`` runs; ``None``: this version has no instance of it."""
        return self.instances.get(connector_id)

    def provider_for(self, capability: Capability, step: Step) -> str:
        """``builtin``, a connector id or, on a combinable step, ``builtin+<connector>``
        (CON4: every capability names every step)."""
        return self.providers.get(capability, {}).get(step, BUILTIN)

    def snapshot(self) -> "CompiledConnectorsSnapshot":
        return CompiledConnectorsSnapshot(
            schema_version=SCHEMA_VERSION,
            instances={
                cid: InstanceSnapshot(
                    endpoint=EndpointSnapshot(deployment=i.endpoint.deployment, url=i.endpoint.url),
                    tenant=i.tenant,
                    secret_refs=dict(i.secret_refs),
                    oauth=None
                    if i.oauth is None
                    else OAuthSnapshot(
                        client_id=i.oauth.client_id,
                        token_path=i.oauth.token_path,
                        token_url=i.oauth.token_url,
                        scope=i.oauth.scope,
                        grant_encoding=i.oauth.grant_encoding,
                    ),
                    attributes=dict(i.attributes),
                    enabled=i.enabled,
                )
                for cid, i in self.instances.items()
            },
            providers={c: dict(m.items()) for c, m in self.providers.items()},
        )

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json())
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: "CompiledConnectorsSnapshot") -> Self:
        return cls(
            instances={
                cid: Instance(
                    connector_id=cid,
                    endpoint=Endpoint(deployment=i.endpoint.deployment, url=i.endpoint.url),
                    tenant=i.tenant,
                    secret_refs=dict(i.secret_refs),
                    oauth=None
                    if i.oauth is None
                    else OAuth(
                        client_id=i.oauth.client_id,
                        token_path=i.oauth.token_path,
                        token_url=i.oauth.token_url,
                        scope=i.oauth.scope,
                        grant_encoding=i.oauth.grant_encoding,
                    ),
                    attributes=dict(i.attributes),
                    enabled=i.enabled,
                )
                for cid, i in snapshot.instances.items()
            },
            providers={c: dict(m.items()) for c, m in snapshot.providers.items()},
        )


class EndpointSnapshot(ContractModel):
    deployment: str | None
    url: str | None


class OAuthSnapshot(ContractModel):
    client_id: str
    token_path: str | None
    token_url: str | None
    scope: str | None
    grant_encoding: Literal["form", "json"]


class InstanceSnapshot(ContractModel):
    endpoint: EndpointSnapshot
    tenant: str
    secret_refs: dict[str, str]
    oauth: OAuthSnapshot | None
    attributes: dict[str, str]
    enabled: bool


class CompiledConnectorsSnapshot(ContractModel):
    """The JSON form of a ``CompiledConnectors``, validated on load (unknown keys refused)."""

    schema_version: Literal[1]
    instances: dict[str, InstanceSnapshot]
    providers: dict[Capability, dict[Step, str]]
