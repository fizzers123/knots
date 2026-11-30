"""The checks of a load, as pure functions (G16: anything that fails is never loaded).

1. **The hash.** The stored ``compiled`` value is ``jsonb``, so its canonical text is
   rebuilt (keys sorted, two-space indent, ASCII, one trailing newline: the form of
   ``CompiledRbac.to_json``). Its SHA-256 must equal the version's ``compiled_sha256``
   **and** the ``compiledSha256`` of the audit record of its promotion (hash-chained,
   written by ``audit_append`` only: CF-T7). The value must round-trip byte for byte.
2. **The guardrails.** ``load_compiled`` validates the value and runs G1 to G17; then the
   guardrail sweep (every reachable role set x action x synthetic resource) runs again in
   this process. A sweep result is cached per compiled hash within the process.
3. **The access suite** of the version (``config/rbac/tests/*.yaml`` at its commit): every
   case must pass. The shipped baseline has no suite of its own.

Refusals carry a ``ConfigLoadRefusal`` and counts or case ids, never a value.

Every domain through its ``ConfigDomainSpec`` (``spec``, RBAC by default): ``sla`` (FT-040)
loads with its own compiler, guardrails SLA1 to SLA6 and suite.
"""

import hashlib
import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass

from vibesoar_contracts.config import ConfigLoadRefusal
from vibesoar_policy.config.domains import (
    RBAC,
    CompiledValue,
    ConfigDomainSpec,
    GuardrailRun,
    SuiteRun,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, RefusalReason

MAX_REPORTED_CASES = 100


class LoadRefusedError(Exception):
    """A version this process will not load. ``detail`` is a code, never a value."""

    def __init__(
        self,
        refusal: ConfigLoadRefusal,
        detail: str,
        *,
        guardrail_failures: int = 0,
        failed_case_ids: tuple[str, ...] = (),
    ) -> None:
        super().__init__(f"{refusal.value}: {detail}")
        self.refusal = refusal
        self.detail = detail
        self.guardrail_failures = guardrail_failures
        self.failed_case_ids = failed_case_ids[:MAX_REPORTED_CASES]


def canonical_text(value: object) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def verify_compiled(
    stored: object,
    column_sha256: str | None,
    recorded_sha256: str | None,
    spec: ConfigDomainSpec = RBAC,
) -> tuple[CompiledValue, str]:
    """The compiled value, checked against both hashes and every guardrail of its domain
    (RBAC: G1 to G17)."""
    if not isinstance(stored, dict) or column_sha256 is None:
        raise LoadRefusedError(ConfigLoadRefusal.UNREADABLE, "no_compiled_value")
    text = canonical_text(stored)
    digest = sha256_hex(text)
    if recorded_sha256 is None:
        raise LoadRefusedError(ConfigLoadRefusal.HASH_MISMATCH, "no_promotion_record")
    if digest != column_sha256 or digest != recorded_sha256:
        raise LoadRefusedError(ConfigLoadRefusal.HASH_MISMATCH, "compiled_hash")
    try:
        compiled = spec.load(text)
    except ConfigRefusedError as error:
        if any(r.reason is RefusalReason.NOT_ROUND_TRIP for r in error.refusals):
            raise LoadRefusedError(ConfigLoadRefusal.UNREADABLE, "not_round_trip") from None
        raise LoadRefusedError(
            ConfigLoadRefusal.GUARDRAILS_FAILED,
            "guardrails",
            guardrail_failures=len(error.refusals),
        ) from None
    if compiled.to_json() != text:
        raise LoadRefusedError(ConfigLoadRefusal.UNREADABLE, "not_round_trip")
    return compiled, digest


_SWEEPS: dict[tuple[str, str], GuardrailRun] = {}
_SWEEPS_LOCK = threading.Lock()
MAX_CACHED_SWEEPS = 16


def sweep(compiled: CompiledValue, digest: str, spec: ConfigDomainSpec = RBAC) -> GuardrailRun:
    """The guardrail suite, once per compiled hash and process. Raises when it fails.
    ``digest`` must be the verified hash of ``compiled`` (:func:`verify_compiled`)."""
    key = (spec.domain.value, digest)
    with _SWEEPS_LOCK:
        result = _SWEEPS.get(key)
    if result is None:
        result = spec.guardrails(compiled)
        with _SWEEPS_LOCK:
            if len(_SWEEPS) >= MAX_CACHED_SWEEPS:
                _SWEEPS.clear()
            _SWEEPS[key] = result
    if not result.passed:
        raise LoadRefusedError(
            ConfigLoadRefusal.GUARDRAILS_FAILED,
            "guardrail_sweep",
            guardrail_failures=result.failure_count,
        )
    return result


def suite_sha256(files: Mapping[str, bytes]) -> str:
    """SHA-256 over ``<stem>\\n<SHA-256 of the file>\\n`` for every file, sorted by stem."""
    lines = "".join(
        f"{name}\n{hashlib.sha256(files[name]).hexdigest()}\n" for name in sorted(files)
    )
    return sha256_hex(lines)


@dataclass(frozen=True)
class SuiteOutcome:
    suite_sha256: str
    result: SuiteRun


def access_suite(
    compiled: CompiledValue, files: Mapping[str, bytes], spec: ConfigDomainSpec = RBAC
) -> SuiteOutcome:
    """Run the version's suite; the outcome is returned whether it passed or not."""
    try:
        suites = spec.load_suites(files)
    except ConfigRefusedError:
        raise LoadRefusedError(ConfigLoadRefusal.ACCESS_SUITE_FAILED, "suite_unreadable") from None
    return SuiteOutcome(suite_sha256(files), spec.run_suites(compiled, suites))
