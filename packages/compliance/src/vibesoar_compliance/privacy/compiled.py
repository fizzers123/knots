"""The compiled value of a ``privacy`` version: the validated ``breach`` document.

``CompiledPrivacy.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/compliance/tests/golden/privacy-2026-11.snapshot``) compares byte for byte:
every default written out, keys sorted. The risk method and the lookups consumers need are
in ``method``.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Self

from vibesoar_compliance.privacy.schema import BreachDocument
from vibesoar_compliance.privacy.vocabulary import DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.schema import DocumentModel


class CompiledPrivacySnapshot(DocumentModel):
    """The stored form; unknown keys refused (the loader's side, G16)."""

    domain: Literal["privacy"] = DOMAIN
    schema_version: Literal[1] = SCHEMA_VERSION
    breach: BreachDocument


@dataclass(frozen=True)
class CompiledPrivacy:
    """One ``privacy`` version. Immutable (the document model is frozen)."""

    breach: BreachDocument

    def snapshot(self) -> CompiledPrivacySnapshot:
        return CompiledPrivacySnapshot(breach=self.breach)

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json(by_alias=True))
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        """SHA-256 (hex) of :meth:`to_json`, encoded as UTF-8 (``compiled_sha256``)."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: CompiledPrivacySnapshot) -> Self:
        return cls(breach=snapshot.breach)

    def __repr__(self) -> str:
        return f"CompiledPrivacy(controllers={len(self.breach.controllers)})"

    __str__ = __repr__
