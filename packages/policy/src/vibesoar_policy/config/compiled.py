"""The compiled value of an ``rbac`` version: a ``PolicySet`` plus the attributes.

The rule tables are the ``PolicySet`` the decision functions read (``active_policy()``).
The attributes are what ``attributes.yaml`` says beyond them: the KNOTS teams and their
IdP groups, the clearance claim and which teams hold which need-to-know topic. They are
part of the version (``needToKnow.hr.grantedToTeams`` is the demo's first change, C14),
so they are part of its canonical JSON and its hash.

``CompiledRbac.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes. ``policy.to_json()`` alone is the form the golden snapshot
compares byte for byte. Loading a stored value back (``compiler.load_compiled``) checks
every guardrail again: a value that does not pass is never used (G16).
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, Role
from vibesoar_policy.config.vocabulary import SCHEMA_VERSION
from vibesoar_policy.policy_set import PolicySet, PolicySnapshot


@dataclass(frozen=True)
class Team:
    """A KNOTS team (assignment group) and the IdP groups whose members are in it."""

    name: str
    capability: Capability
    idp_groups: frozenset[str]


@dataclass(frozen=True)
class NeedToKnowTopic:
    """A need-to-know topic (``hr``): which roles may read it, which teams hold it."""

    roles: frozenset[Role]
    granted_to_teams: frozenset[str]


@dataclass(frozen=True)
class RbacAttributes:
    teams: Mapping[str, Team]
    clearance_claim: str
    need_to_know: Mapping[str, NeedToKnowTopic]

    def __post_init__(self) -> None:
        object.__setattr__(self, "teams", MappingProxyType(dict(self.teams)))
        object.__setattr__(self, "need_to_know", MappingProxyType(dict(self.need_to_know)))


class TeamSnapshot(ContractModel):
    name: str
    capability: Capability
    idp_groups: tuple[str, ...]
    """Sorted."""


class NeedToKnowSnapshot(ContractModel):
    roles: tuple[Role, ...]
    """Sorted by value."""
    granted_to_teams: tuple[str, ...]
    """Sorted."""


class AttributesSnapshot(ContractModel):
    teams: dict[str, TeamSnapshot]
    clearance_claim: str
    need_to_know: dict[str, NeedToKnowSnapshot]


class CompiledSnapshot(ContractModel):
    """The JSON form of a ``CompiledRbac``, validated on load (unknown keys refused)."""

    schema_version: Literal[1]
    policy: PolicySnapshot
    attributes: AttributesSnapshot


@dataclass(frozen=True)
class CompiledRbac:
    policy: PolicySet
    attributes: RbacAttributes

    def snapshot(self) -> CompiledSnapshot:
        attributes = self.attributes
        return CompiledSnapshot(
            schema_version=SCHEMA_VERSION,
            policy=PolicySnapshot.of(self.policy),
            attributes=AttributesSnapshot(
                teams={
                    team_id: TeamSnapshot(
                        name=team.name,
                        capability=team.capability,
                        idp_groups=tuple(sorted(team.idp_groups)),
                    )
                    for team_id, team in attributes.teams.items()
                },
                clearance_claim=attributes.clearance_claim,
                need_to_know={
                    topic: NeedToKnowSnapshot(
                        roles=tuple(sorted(holder.roles, key=lambda r: r.value)),
                        granted_to_teams=tuple(sorted(holder.granted_to_teams)),
                    )
                    for topic, holder in attributes.need_to_know.items()
                },
            ),
        )

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json())
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        """SHA-256 (hex) of :meth:`to_json`, encoded as UTF-8 (``compiled_sha256``)."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: CompiledSnapshot) -> Self:
        attributes = snapshot.attributes
        return cls(
            policy=PolicySet.from_snapshot(snapshot.policy),
            attributes=RbacAttributes(
                teams={
                    team_id: Team(team.name, team.capability, frozenset(team.idp_groups))
                    for team_id, team in attributes.teams.items()
                },
                clearance_claim=attributes.clearance_claim,
                need_to_know={
                    topic: NeedToKnowTopic(frozenset(t.roles), frozenset(t.granted_to_teams))
                    for topic, t in attributes.need_to_know.items()
                },
            ),
        )
