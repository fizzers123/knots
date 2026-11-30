"""What one process has loaded: an immutable ``Snapshot``, swapped as a whole.

A request or task reads the snapshot once, at its start, so it never mixes two versions
(CF-T8). ``policyVersion`` is ``code`` while no version was ever activated (the rule
tables of the code, byte-identical to the shipped baseline) and ``rbac:<version>`` once
a version is loaded.

Every other domain (``sla``, FT-040) is loaded by a loader of its own and carried in
``others``: a request binds each of them (``ConfigDomainSpec.bind``) next to RBAC, and the
snapshot is available only when every domain is (G16). ``policyVersion`` stays RBAC's.
"""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from vibesoar_contracts.config import CODE_POLICY_VERSION, ConfigDomainId
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.domains import CompiledValue

from .shadow import ShadowRecorder

DOMAIN = ConfigDomainId.RBAC


def version_label(version: int, domain: ConfigDomainId = DOMAIN) -> str:
    """``policyVersion`` of a loaded version: ``rbac:2`` (``sla:2`` for that domain)."""
    return f"{domain.value}:{version}"


def parse_label(label: str) -> int | None:
    """The version number of ``rbac:<n>``; ``None`` for ``code`` or anything else."""
    prefix = f"{DOMAIN.value}:"
    if not label.startswith(prefix) or not label[len(prefix) :].isdigit():
        return None
    number = int(label[len(prefix) :])
    return number if number >= 1 else None


class Availability(StrEnum):
    READY = "ready"
    """A verified version (or ``code``, before any activation) decides."""
    UNAVAILABLE = "config_unavailable"
    """An activation exists but no version could be loaded: nothing is decided (G16)."""


@dataclass(frozen=True)
class LoadedVersion:
    version_id: UUID
    version: int
    compiled_sha256: str
    compiled: CompiledValue
    commit_sha: str | None
    domain: ConfigDomainId = DOMAIN

    @property
    def label(self) -> str:
        return version_label(self.version, self.domain)


@dataclass(frozen=True)
class Candidate:
    """The version in TEST, decided next to PROD while it is there (shadow evaluation)."""

    version_id: UUID
    version: int
    compiled: CompiledRbac
    """Only RBAC has a shadow evaluation (``ConfigDomainSpec.shadow``)."""
    recorder: ShadowRecorder


@dataclass(frozen=True)
class Snapshot:
    availability: Availability
    loaded: LoadedVersion | None = None
    candidate: Candidate | None = None
    others: tuple[LoadedVersion, ...] = ()
    """The loaded versions of the other domains (``sla``); none before their activation."""
    unavailable: tuple[ConfigDomainId, ...] = ()
    """Domains with an activation but no loadable version (G16)."""

    @property
    def label(self) -> str:
        return CODE_POLICY_VERSION if self.loaded is None else self.loaded.label

    @property
    def available(self) -> bool:
        return self.availability is Availability.READY


CODE = Snapshot(Availability.READY)
"""No activation yet: the code's rules decide (``policyVersion`` ``code``)."""
UNAVAILABLE = Snapshot(Availability.UNAVAILABLE)
