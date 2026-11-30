"""The compiler: ``sla`` documents → ``CompiledSla`` (FT-040), as ``config.compiler`` for RBAC.

:func:`compile_sla` reads the three documents of a version (``policies``, ``assignments``,
``vulnerability``) in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. the safe YAML reader (no anchors, aliases, tags, directives, duplicate keys);
3. no ``config.*`` key anywhere (G17);
4. the strict schema, every error with its path;
5. the schema version of each document;
6. the compiled value, then every guardrail SLA1 to SLA6 on it.

It returns a :class:`CompiledSla` or raises ``ConfigRefusedError`` with **every** refusal
of the step that failed. :func:`load_compiled` is the loader's side (G16).

The shipped baseline (``baseline/sla/*.yaml``) is today's values without a change: the
``sla_policies`` rows of the demo seed and ``vibesoar_policy.sla.VULNERABILITY_SLA_DAYS``
with the severity days of the vulnerability decision; ``compile_baseline().to_json()``
equals the golden snapshot ``packages/policy/tests/golden/sla-2026-11.json``.
"""

import re
from collections.abc import Mapping
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.enums import Priority, RiskClass
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.sla.compiled import CompiledSla, CompiledSlaSnapshot, Policy, Target
from vibesoar_policy.config.sla.guardrails import check_compiled
from vibesoar_policy.config.sla.schema import (
    AssignmentsDocument,
    PoliciesDocument,
    VulnerabilityDocument,
)
from vibesoar_policy.config.sla.vocabulary import DOCUMENTS, DOMAIN, SCHEMA_VERSION
from vibesoar_policy.config.yaml_safe import read_yaml

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config"
BASELINE_FOLDER = ("baseline", "sla")
_DOCUMENT_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def _safe_name(name: str) -> str:
    return name if _DOCUMENT_NAME.match(name) else DOMAIN


def _size_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    total = 0
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            return [Refusal(_safe_name(name), R.TOO_LARGE)]
    return []


def _parse[M: DocumentModel](
    model: type[M], document: str, raw: bytes, refusals: list[Refusal]
) -> M | None:
    try:
        data = read_yaml(document, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(document, data)
        parsed = validate(model, document, data)
    except RecursionError:
        refusals.append(Refusal(document, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(parsed)
        return None
    return parsed


def _build(
    policies: PoliciesDocument,
    assignments: AssignmentsDocument,
    vulnerability: VulnerabilityDocument,
) -> CompiledSla:
    return CompiledSla(
        policies={
            policy_id: Policy(
                id=policy_id,
                name=spec.name,
                priority=spec.priority,
                targets=tuple(Target(t.name, t.minutes, t.business_hours) for t in spec.targets),
                pause_states=frozenset(spec.pause_states),
            )
            for policy_id, spec in policies.policies.items()
        },
        assignments={
            ticket_type: {
                Priority.CRITICAL: row.critical,
                Priority.HIGH: row.high,
                Priority.MEDIUM: row.medium,
                Priority.LOW: row.low,
            }
            for ticket_type, row in assignments.ticket_types.items()
        },
        host_days_table={
            environment: {
                ServiceCriticality.TIER0: row.tier0,
                ServiceCriticality.TIER1: row.tier1,
                ServiceCriticality.TIER2: row.tier2,
                ServiceCriticality.TIER3: row.tier3,
            }
            for environment, row in vulnerability.host_days.items()
        },
        severity_days_table={
            RiskClass.CRITICAL: vulnerability.severity_days.critical,
            RiskClass.HIGH: vulnerability.severity_days.high,
            RiskClass.MEDIUM: vulnerability.severity_days.medium,
            RiskClass.LOW: vulnerability.severity_days.low,
        },
    )


def compile_sla(files: Mapping[str, bytes]) -> CompiledSla:
    """Compile the documents of one ``sla`` version (``{"policies": <bytes>, ...}``)."""
    refusals = _size_refusals(files)
    if refusals:
        raise ConfigRefusedError(refusals)
    refusals += [
        Refusal(_safe_name(name), R.UNKNOWN_DOCUMENT) for name in files if name not in DOCUMENTS
    ]
    refusals += [Refusal(name, R.MISSING_DOCUMENT) for name in DOCUMENTS if name not in files]
    if refusals:
        raise ConfigRefusedError(refusals)
    policies = _parse(PoliciesDocument, "policies", files["policies"], refusals)
    assignments = _parse(AssignmentsDocument, "assignments", files["assignments"], refusals)
    vulnerability = _parse(VulnerabilityDocument, "vulnerability", files["vulnerability"], refusals)
    if refusals or policies is None or assignments is None or vulnerability is None:
        raise ConfigRefusedError(refusals or [Refusal(DOMAIN, R.EMPTY_DOCUMENT)])
    versions = (
        ("policies", policies.schema_version),
        ("assignments", assignments.schema_version),
        ("vulnerability", vulnerability.schema_version),
    )
    wrong = [
        Refusal(f"{name}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1)
        for name, version in versions
        if version != SCHEMA_VERSION
    ]
    if wrong:
        raise ConfigRefusedError(wrong)
    compiled = _build(policies, assignments, vulnerability)
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def load_compiled(text: str | bytes) -> CompiledSla:
    """A stored compiled value, validated and checked by every guardrail again (G16)."""
    try:
        compiled = CompiledSla.from_snapshot(CompiledSlaSnapshot.model_validate_json(text))
    except ValueError:
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    found = check_compiled(compiled)
    if found:
        raise ConfigRefusedError(found)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/sla/<name>.yaml`` of this package."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(*BASELINE_FOLDER)
    return {name: folder.joinpath(f"{name}.yaml").read_bytes() for name in DOCUMENTS}


@cache
def compile_baseline() -> CompiledSla:
    """The shipped baseline, compiled once per process: today's values."""
    return compile_sla(baseline_documents())
