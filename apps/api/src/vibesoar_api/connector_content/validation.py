"""Validation of one version at sync (ADR 0018 section 5, step 2), in the API process.

What runs here is pure code over the definition (K4: definitions, never scripts):

- ``schema``: CN-011's folder rules (allowed files, sizes, UTF-8) and the safe loader with
  the strict schema; a scenario of the PROD version that the commit removes is refused
  (``scenario_removed``, as ADR 0015); a commit of an unmapped author is refused
  (``unmapped_author``);
- ``compile``: the compiler with the guardrails it checks while it compiles. A refusal
  of the compiler names its path, reason and guardrail;
- ``kinds`` and ``guardrails``: the contract check against the kinds (CG10, CG19) and the
  guardrail suite, again on exactly the compiled hash (``verify_compiled``).

The **replay tests** and the scripts' unit tests run in the worker (CN-022, CN-023): the
sync queues them as a ``running`` test run (``service.queue_tests``). A version that
passes the static checks is ``validated``; the worker's result can still make it
``invalid`` (the state machine allows ``validated`` and ``in_test`` to ``invalid``), and
the promotion gate asks for the replay check and a passing run on this compiled hash.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from vibesoar_api.connector_content.files import ConnectorFiles, sha256
from vibesoar_connector_sdk.content import (
    Compilation,
    DefinitionRefusedError,
    StructuralDiff,
    compile_definition,
    read_folder,
    structural_diff,
    verify_compiled,
)
from vibesoar_connector_sdk.content.refusals import schema_path
from vibesoar_connector_sdk.plan import CompiledDefinition, Effect, ScriptImplementation
from vibesoar_contracts.connector_content import (
    MAX_FAILURES,
    ConnectorCheck,
    ConnectorCheckKind,
    ConnectorFailure,
    ConnectorVersionStatus,
    ScriptHash,
)

UNMAPPED_AUTHOR = "unmapped_author"
SCENARIO_REMOVED = "scenario_removed"
HASH_MISMATCH = "hash_mismatch"


@dataclass(frozen=True)
class ChangeFlags:
    """``reads_changed``, ``actions_changed``, ``owner_approval_required`` against PROD."""

    reads_changed: bool
    actions_changed: bool
    owner_approval_required: bool


@dataclass(frozen=True)
class Validation:
    compilation: Compilation | None
    checks: tuple[ConnectorCheck, ...]
    flags: ChangeFlags | None = None
    script_hashes: tuple[ScriptHash, ...] = field(default_factory=tuple)

    @property
    def status(self) -> ConnectorVersionStatus:
        if self.compilation is not None and all(c.passed for c in self.checks):
            return ConnectorVersionStatus.VALIDATED
        return ConnectorVersionStatus.INVALID

    def failures(self) -> list[ConnectorFailure]:
        return [f for c in self.checks for f in c.failures]


def _check(
    kind: ConnectorCheckKind,
    failures: list[ConnectorFailure],
    now: datetime,
    compiled_sha256: str | None = None,
) -> ConnectorCheck:
    return ConnectorCheck(
        kind=kind,
        passed=not failures,
        compiled_sha256=compiled_sha256,
        failures=failures[:MAX_FAILURES],
        failure_count=len(failures),
        checked_at=now,
    )


def refused(kind: ConnectorCheckKind, path: str, reason: str, now: datetime) -> Validation:
    """A version refused before it compiled, with one failure at ``path``."""
    return Validation(None, (_check(kind, [ConnectorFailure(path=path, reason=reason)], now),))


def script_hashes(compilation: Compilation, files: ConnectorFiles) -> tuple[ScriptHash, ...]:
    """``ScriptHash`` of every script action: the script and its test, hashed from the
    committed files (CN-T15). The compiler refuses a script without its test."""
    plan = compilation.compiled.connector
    if plan is None:
        return ()
    hashes = {files.content_path(p): sha256(d) for p, d in files.files.items()}
    found: list[ScriptHash] = []
    for action_id, impl in sorted(plan.actions.items()):
        if not isinstance(impl, ScriptImplementation):
            continue
        test = impl.script.replace("/actions/", "/actions/test_", 1)
        found.append(
            ScriptHash(
                action_id=action_id,
                path=impl.script,
                sha256=hashes.get(impl.script, impl.script_sha256),
                test_sha256=hashes.get(test, sha256(b"")),
            )
        )
    return tuple(found)


def flags_against(prod: CompiledDefinition | None, candidate: CompiledDefinition) -> ChangeFlags:
    """What the candidate changes against PROD. Without a PROD version every read and
    every action is new: an action, any write or any named statement (a hunt or baseline
    template, LY-032, LY-T10) needs the owner team. A PROD of another connector id has no
    diff: everything changed."""
    if prod is None:
        plan = candidate.connector
        actions = bool(plan is not None and plan.actions)
        writes = bool(candidate.requests_by_effect(Effect.WRITE))
        statements = any(r.statements for r in candidate.requests.values())
        return ChangeFlags(True, actions, actions or writes or statements)
    diff = diff_or_none(prod, candidate)
    if diff is None:
        return ChangeFlags(True, True, True)
    return ChangeFlags(diff.reads_changed, diff.actions_changed, diff.owner_approval_required)


def diff_or_none(before: CompiledDefinition, after: CompiledDefinition) -> StructuralDiff | None:
    try:
        return structural_diff(before, after)
    except ValueError:
        return None


def validate(
    files: ConnectorFiles,
    *,
    prod: CompiledDefinition | None,
    prod_scenarios: Mapping[str, str],
    now: datetime,
) -> Validation:
    """Schema, compile, kinds and guardrails of one version; never raises for content."""
    try:
        folder = read_folder(files.connector_id, files.files)
    except DefinitionRefusedError as error:
        return Validation(None, (_check(ConnectorCheckKind.SCHEMA, error.failures(), now),))
    removed = [
        ConnectorFailure(
            path=schema_path("files", "scenarios", f"{scenario}.yaml"), reason=SCENARIO_REMOVED
        )
        for scenario in sorted(set(prod_scenarios) - set(files.scenarios))
    ]
    try:
        compilation = compile_definition(
            folder.definition, scripts=folder.scripts, expected_id=files.connector_id
        )
    except DefinitionRefusedError as error:
        schema = [r.failure() for r in error.refusals if r.check is ConnectorCheckKind.SCHEMA]
        if schema or removed:
            return Validation(None, (_check(ConnectorCheckKind.SCHEMA, [*schema, *removed], now),))
        return Validation(
            None,
            (
                _check(ConnectorCheckKind.SCHEMA, [], now),
                _check(ConnectorCheckKind.COMPILE, error.failures(), now),
            ),
        )
    if removed:
        return Validation(None, (_check(ConnectorCheckKind.SCHEMA, removed, now),))
    digest = compilation.sha256
    kinds: list[ConnectorFailure] = []
    guardrails: list[ConnectorFailure] = []
    try:
        verify_compiled(compilation.canonical_json, digest)
    except DefinitionRefusedError as error:
        for refusal in error.refusals:
            target = kinds if refusal.check is ConnectorCheckKind.KINDS else guardrails
            target.append(refusal.failure())
    checks = (
        _check(ConnectorCheckKind.SCHEMA, [], now),
        _check(ConnectorCheckKind.COMPILE, [], now, digest),
        _check(ConnectorCheckKind.KINDS, kinds, now, digest),
        _check(ConnectorCheckKind.GUARDRAILS, guardrails, now, digest),
    )
    return Validation(
        compilation,
        checks,
        flags_against(prod, compilation.compiled),
        script_hashes(compilation, files),
    )


@dataclass(frozen=True)
class TodayCheck:
    """A stored compiled value against today's code: hash, canonical form, the kinds and
    the guardrail suite (``verify_compiled``)."""

    passed: bool
    reason: str | None = None
    paths: tuple[str, ...] = ()


def check_today(data: bytes, expected_sha256: str) -> TodayCheck:
    try:
        verify_compiled(data, expected_sha256)
    except DefinitionRefusedError as error:
        first = error.refusals[0]
        return TodayCheck(False, first.reason.value, tuple(r.path for r in error.refusals[:20]))
    return TodayCheck(True)


__all__ = [
    "HASH_MISMATCH",
    "SCENARIO_REMOVED",
    "UNMAPPED_AUTHOR",
    "ChangeFlags",
    "TodayCheck",
    "Validation",
    "check_today",
    "diff_or_none",
    "flags_against",
    "refused",
    "script_hashes",
    "validate",
]
