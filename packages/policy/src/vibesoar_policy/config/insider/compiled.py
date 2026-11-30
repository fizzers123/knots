"""The compiled value of an ``insider`` version: the validated ``guardrails`` document.

``CompiledInsider.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/policy/tests/golden/insider-2026-11.snapshot``) compares byte for byte: every
default written out, keys sorted. What a version decides for a case (the floors, the
review date, the retention) is in ``floors``.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Self

from vibesoar_policy.config.insider.schema import GuardrailsDocument
from vibesoar_policy.config.insider.vocabulary import DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.schema import DocumentModel


class CompiledInsiderSnapshot(DocumentModel):
    """The stored form; unknown keys refused (the loader's side, G16)."""

    domain: Literal["insider"] = DOMAIN
    schema_version: Literal[1] = SCHEMA_VERSION
    guardrails: GuardrailsDocument


@dataclass(frozen=True)
class CompiledInsider:
    """One ``insider`` version. Immutable (the document model is frozen)."""

    guardrails: GuardrailsDocument

    @property
    def enabled_trigger_kinds(self) -> frozenset[str]:
        """The trigger kinds a case may open from in this version."""
        return frozenset(k for k, v in self.guardrails.trigger_kinds.items() if v.enabled)

    @property
    def legal_entity_ids(self) -> frozenset[str]:
        """The legal entities whose employees a case may be about (IRG8)."""
        return frozenset(self.guardrails.legal_entities)

    def snapshot(self) -> CompiledInsiderSnapshot:
        return CompiledInsiderSnapshot(guardrails=self.guardrails)

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json(by_alias=True))
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        """SHA-256 (hex) of :meth:`to_json`, encoded as UTF-8 (``compiled_sha256``)."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: CompiledInsiderSnapshot) -> Self:
        return cls(guardrails=snapshot.guardrails)

    def __repr__(self) -> str:
        g = self.guardrails
        return (
            f"CompiledInsider(triggerKinds={len(self.enabled_trigger_kinds)}, "
            f"legalEntities={len(g.legal_entities)})"
        )

    __str__ = __repr__
