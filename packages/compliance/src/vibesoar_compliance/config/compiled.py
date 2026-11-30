"""The compiled value of a ``compliance`` version: every regime and every framework.

``CompiledCompliance.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/compliance/tests/golden/compliance-2026-11.snapshot``) compares byte for byte.
The documents are today's document models (``RegimeDocument``, ``FrameworkDocument``)
with every default written out, so the snapshot holds every deadline, offset, calendar,
criterion and control exactly as the clocks and the control view read them.

:meth:`CompiledCompliance.catalog` is the value consumers read: the same ``Catalog`` the
file loader (``load_catalog``) gives, so the clocks, the suggestions, the drafts and the
control view run unchanged on a loaded version.
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self

from vibesoar_compliance.catalog import Catalog
from vibesoar_compliance.config.vocabulary import SCHEMA_VERSION
from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument
from vibesoar_contracts.base import ContractModel


class CompiledComplianceSnapshot(ContractModel):
    """The stored form; unknown keys refused (the loader's side, G16)."""

    domain: Literal["compliance"] = "compliance"
    schema_version: Literal[1] = SCHEMA_VERSION
    regimes: dict[str, RegimeDocument]
    frameworks: dict[str, FrameworkDocument]


@dataclass(frozen=True)
class CompiledCompliance:
    """Regimes and frameworks by id. Immutable."""

    regimes: Mapping[str, RegimeDocument]
    frameworks: Mapping[str, FrameworkDocument]

    def __post_init__(self) -> None:
        object.__setattr__(self, "regimes", MappingProxyType(dict(sorted(self.regimes.items()))))
        object.__setattr__(
            self, "frameworks", MappingProxyType(dict(sorted(self.frameworks.items())))
        )

    def snapshot(self) -> CompiledComplianceSnapshot:
        return CompiledComplianceSnapshot(
            regimes=dict(self.regimes), frameworks=dict(self.frameworks)
        )

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json(by_alias=True))
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        """SHA-256 (hex) of :meth:`to_json`, encoded as UTF-8 (``compiled_sha256``)."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    def catalog(self) -> Catalog:
        """The catalog consumers read, as ``load_catalog`` builds it from files."""
        return Catalog(frameworks=dict(self.frameworks), regimes=dict(self.regimes))

    @classmethod
    def from_catalog(cls, catalog: Catalog) -> Self:
        return cls(regimes=dict(catalog.regimes), frameworks=dict(catalog.frameworks))

    @classmethod
    def from_snapshot(cls, snapshot: CompiledComplianceSnapshot) -> Self:
        return cls(regimes=dict(snapshot.regimes), frameworks=dict(snapshot.frameworks))
