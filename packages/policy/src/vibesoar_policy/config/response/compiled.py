"""The compiled value of a ``response`` version: per playbook, its version and values.

``CompiledResponse.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/policy/tests/golden/response-2026-11.json``) compares byte for byte.
:meth:`PlaybookValues.sha256` is the ``configSha256`` a preview shows and
``playbook.started`` carries: the canonical JSON of ``playbookId``, ``playbookVersion``
and ``values``.
"""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_policy.config.response.vocabulary import SCHEMA_VERSION

type ConfigValue = bool | int | str | tuple[bool | int | str, ...]


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _scalar(value: object) -> bool | int | str:
    if isinstance(value, bool | int | str):
        return value
    msg = "a configured value is a string, an integer, a boolean or a list of those"
    raise TypeError(msg)


def _frozen(value: object) -> ConfigValue:
    if isinstance(value, list | tuple):
        return tuple(_scalar(v) for v in value)
    return _scalar(value)


@dataclass(frozen=True)
class PlaybookValues:
    playbook_id: str
    playbook_version: int
    values: Mapping[str, ConfigValue]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "values", MappingProxyType({k: _frozen(v) for k, v in self.values.items()})
        )

    @classmethod
    def of(cls, playbook_id: str, playbook_version: int, raw: Mapping[str, object]) -> Self:
        """From parsed or stored JSON; ``TypeError`` for anything but the value types."""
        return cls(playbook_id, playbook_version, {k: _frozen(v) for k, v in raw.items()})

    def json_values(self) -> dict[str, JsonValue]:
        """The values as JSON (lists for lists), for rendering and for the preview."""
        return {k: list(v) if isinstance(v, tuple) else v for k, v in self.values.items()}

    def sha256(self) -> str:
        body = {
            "playbookId": self.playbook_id,
            "playbookVersion": self.playbook_version,
            "values": self.json_values(),
        }
        return hashlib.sha256(_canonical(body).encode()).hexdigest()

    def __repr__(self) -> str:
        """Id and version only: the values never reach a log line."""
        return f"PlaybookValues({self.playbook_id!r}, v{self.playbook_version})"

    __str__ = __repr__


@dataclass(frozen=True)
class CompiledResponse:
    playbooks: Mapping[str, PlaybookValues]

    def __post_init__(self) -> None:
        object.__setattr__(self, "playbooks", MappingProxyType(dict(self.playbooks)))

    def __repr__(self) -> str:
        return f"CompiledResponse(playbooks={len(self.playbooks)})"

    def values_for(self, playbook_id: str) -> PlaybookValues | None:
        """The values of ``playbook_id``; ``None``: this version has none."""
        return self.playbooks.get(playbook_id)

    def with_values(self, *extra: PlaybookValues) -> "CompiledResponse":
        """This version with further playbooks' values (tests and the worker's suite)."""
        return CompiledResponse({**self.playbooks, **{v.playbook_id: v for v in extra}})

    def snapshot(self) -> "CompiledResponseSnapshot":
        return CompiledResponseSnapshot(
            schema_version=SCHEMA_VERSION,
            playbooks={
                pid: PlaybookValuesSnapshot(
                    playbook_version=p.playbook_version, values=p.json_values()
                )
                for pid, p in self.playbooks.items()
            },
        )

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        return _canonical(json.loads(self.snapshot().model_dump_json()))

    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: "CompiledResponseSnapshot") -> Self:
        return cls(
            {
                pid: PlaybookValues.of(pid, p.playbook_version, p.values)
                for pid, p in snapshot.playbooks.items()
            }
        )


class PlaybookValuesSnapshot(ContractModel):
    playbook_version: int
    values: dict[str, JsonValue]


class CompiledResponseSnapshot(ContractModel):
    """The JSON form of a ``CompiledResponse``, validated on load (unknown keys refused)."""

    schema_version: Literal[1]
    playbooks: dict[str, PlaybookValuesSnapshot]
