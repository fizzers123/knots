"""The registry of configuration domains: what each domain plugs into the life cycle.

ADR 0017 gives every domain the same life cycle (sync, deploy to TEST with a justification,
impact, owner approval bound to the hashes, four-eyes promotion, degraded, a bounded
rollback, break-glass, loading with verification, evidence). The pipeline in the API
(``vibesoar_api.config``) and the loaders of every process (``config_runtime``,
``vibesoar_worker.config``) are written once, against :class:`ConfigDomainSpec`; a domain
brings only its own parts:

- **schema and compiler**: :meth:`~ConfigDomainSpec.compile` (``compile_rbac``,
  ``compile_sla``);
- **the stored value, checked again** (G16): :meth:`~ConfigDomainSpec.load`;
- **version 1**: :meth:`~ConfigDomainSpec.baseline` and
  :meth:`~ConfigDomainSpec.baseline_documents` (``baseline/<domain>/``);
- **the guardrail suite** (code): :meth:`~ConfigDomainSpec.guardrails` (RBAC: the sweep of
  about 650 000 decisions; SLA: SLA1 to SLA6, which every compile and load runs too);
- **the bank's suite** (content): :meth:`~ConfigDomainSpec.load_suites`,
  :meth:`~ConfigDomainSpec.run_suites`, :meth:`~ConfigDomainSpec.compare_suites`;
- **the structural diff**: :meth:`~ConfigDomainSpec.structural_diff` (RBAC: role, action
  and type; SLA: type, priority and clock, and the vulnerability days);
- **impact on people**: :attr:`~ConfigDomainSpec.people_impact` (RBAC: gainers and losers
  from the directory; SLA: not applicable, nobody gains a permission);
- **shadow evaluation**: :attr:`~ConfigDomainSpec.shadow` (RBAC: every ``can()``; SLA: not
  applicable, with its reason);
- **binding in a request or job**: :meth:`~ConfigDomainSpec.bind` (RBAC: ``use_policy`` and
  ``use_attributes``; SLA: ``use_sla``).

A later domain (``response``; ``connectors`` and ``detection`` did) adds one module with a
``ConfigDomainSpec`` subclass and one line in :data:`_SPECS`, plus its value in
``ConfigDomainId`` and in the ``config_domain`` check of the database (both contracts).
A domain whose code lives in its own package (``compliance``: ``vibesoar_compliance``,
which depends on this one) is listed in :func:`_package_specs` instead and imported when
the registry is first read, never at import time. The pipeline itself is not edited
again. Who may run each step, the owner team and the gate
stay code (G17), the same for every domain.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime
from functools import cache
from typing import Protocol

from vibesoar_contracts.config import (
    AccessImpact,
    ConfigDomainId,
    ConfigFailure,
    ImpactDiffLine,
    ImpactDirection,
    ImpactTotals,
    ShadowCoverage,
)
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config import compiler as rbac_compiler
from vibesoar_policy.config import impact as rbac_impact
from vibesoar_policy.config import suite as rbac_suite
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.sla import compiler as sla_compiler
from vibesoar_policy.config.sla import impact as sla_impact
from vibesoar_policy.config.sla import suite as sla_suite
from vibesoar_policy.config.sla.active import use_sla
from vibesoar_policy.config.sla.compiled import CompiledSla
from vibesoar_policy.config.sla.guardrails import GUARDRAILS as SLA_GUARDRAILS
from vibesoar_policy.config.sla.guardrails import check_compiled as sla_check
from vibesoar_policy.config.sla.vocabulary import DOCUMENTS as SLA_DOCUMENTS
from vibesoar_policy.config.sweep import SweepResult, guardrail_sweep
from vibesoar_policy.config.vocabulary import DOCUMENTS as RBAC_DOCUMENTS


class CompiledValue(Protocol):
    """What the pipeline needs of a domain's compiled value: its canonical JSON
    (``config_versions.compiled``) and that text's SHA-256 (``compiled_sha256``)."""

    def to_json(self) -> str: ...

    def sha256(self) -> str: ...


@dataclass(frozen=True)
class GuardrailRun:
    """The guardrail suite (code) on one compiled value: failures name invariants and
    guardrail ids, never values."""

    decisions: int
    failure_count: int
    failures: tuple[ConfigFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return self.failure_count == 0


@dataclass(frozen=True)
class CaseOutcome:
    case_id: str
    reason: str
    """A reason code (the decision's for RBAC, ``target_too_long`` and the like for SLA)."""


@dataclass(frozen=True)
class SuiteRun:
    """The bank's suite (content) on one compiled value."""

    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[CaseOutcome, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def failed_case_ids(self) -> tuple[str, ...]:
        return tuple(f.case_id for f in self.failures)


@dataclass(frozen=True)
class SuiteSet:
    """The parsed suites of one version; opaque outside its domain's spec."""

    domain: ConfigDomainId
    suites: tuple[object, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.suites


@dataclass(frozen=True)
class SuiteDiff:
    """A candidate suite against the PROD suite: removed cases are refused
    (``access_case_removed``), changed ones need the owner approval (CF-T4)."""

    removed_case_ids: tuple[str, ...] = ()
    changed_case_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class NotApplicable:
    """A part of the life cycle a domain does not have, and why (shown in the gate)."""

    reason: str


class DomainMismatchError(TypeError):
    """A value of another domain was handed to a spec: a programming error, fail closed."""


class ConfigDomainSpec(ABC):
    """One domain's parts of the life cycle. Every method is pure; refusals are
    ``ConfigRefusedError`` with paths, reason codes and guardrail ids only."""

    domain: ConfigDomainId
    documents: tuple[str, ...]
    """The document names of ``config/<domain>/<name>.yaml``."""
    people_impact: bool
    """Whether the impact report lists people who gain or lose (from the directory). When
    ``False`` the report is the structural diff alone, nobody is a gainer, and a directory
    sync never makes it stale."""
    shadow: NotApplicable | None
    """``None``: candidates are shadow-evaluated next to PROD (the gate needs 24 h and
    1000 decisions). Otherwise the gate's ``shadow`` check is waived with this reason."""
    shadow_in_requests: bool = True
    """``True``: the loaders of the API and the worker decide every request's and task's
    authorization with the candidate next to PROD (RBAC). ``False``: the domain's own
    evaluator fills the running window (``detection``: the suppressions sweep of the worker
    replays every stored signal with the candidate's standing rules, ADR 0025 S1)."""
    owner_approves_every_change: str | None = None
    """``None``: the owner approves a wider change (a gain, a wider line, a changed case).
    Otherwise every change needs the owner approval, and this says why (``compliance``)."""

    @abstractmethod
    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue: ...

    @abstractmethod
    def load(self, text: str | bytes) -> CompiledValue: ...

    @abstractmethod
    def baseline(self) -> CompiledValue: ...

    @abstractmethod
    def baseline_documents(self) -> dict[str, bytes]: ...

    @abstractmethod
    def guardrails(self, compiled: CompiledValue) -> GuardrailRun: ...

    @abstractmethod
    def load_suites(self, files: Mapping[str, bytes]) -> SuiteSet: ...

    @abstractmethod
    def run_suites(
        self, compiled: CompiledValue, suites: SuiteSet, *, pinned_only: bool = False
    ) -> SuiteRun: ...

    @abstractmethod
    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff: ...

    @abstractmethod
    def structural_diff(
        self, before: CompiledValue, after: CompiledValue
    ) -> list[ImpactDiffLine]: ...

    @abstractmethod
    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        """Make ``compiled`` what decisions read inside the ``with`` block."""


def rbac_value(compiled: CompiledValue) -> CompiledRbac:
    if not isinstance(compiled, CompiledRbac):
        raise DomainMismatchError(ConfigDomainId.RBAC.value)
    return compiled


def _rbac_suites(suites: SuiteSet) -> tuple[rbac_suite.AccessSuite, ...]:
    if suites.domain is not ConfigDomainId.RBAC:
        raise DomainMismatchError(ConfigDomainId.RBAC.value)
    return tuple(s for s in suites.suites if isinstance(s, rbac_suite.AccessSuite))


def sweep_failures(result: SweepResult) -> tuple[ConfigFailure, ...]:
    """The sweep names invariants, never values: ``sweep.<invariant>``."""
    return tuple(
        ConfigFailure(
            path=f"sweep.{f.invariant.value}", reason=f.invariant.value, guardrail=f.guardrail.value
        )
        for f in result.failures
    )


class RbacSpec(ConfigDomainSpec):
    """The access rules (ADR 0017 section 3), as they ran before the registry."""

    domain = ConfigDomainId.RBAC
    documents = tuple(RBAC_DOCUMENTS)
    people_impact = True
    shadow = None

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return rbac_compiler.compile_rbac(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return rbac_compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return rbac_compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return rbac_compiler.baseline_documents()

    def sweep(self, compiled: CompiledValue) -> SweepResult:
        """The sweep itself, kept per canonical hash by its callers (``validation.sweep``
        in the API, ``verify.sweep`` in every process)."""
        return guardrail_sweep(rbac_value(compiled).policy)

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        result = self.sweep(compiled)
        return GuardrailRun(result.decisions, result.failure_count, sweep_failures(result))

    def load_suites(self, files: Mapping[str, bytes]) -> SuiteSet:
        return SuiteSet(self.domain, rbac_suite.load_suites(files))

    def run_suites(
        self, compiled: CompiledValue, suites: SuiteSet, *, pinned_only: bool = False
    ) -> SuiteRun:
        result = rbac_suite.run_suites(
            rbac_value(compiled).policy, _rbac_suites(suites), pinned_only=pinned_only
        )
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = rbac_suite.compare_suites(_rbac_suites(prod), _rbac_suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return rbac_impact.structural_diff(rbac_value(before), rbac_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind_rbac(rbac_value(compiled))


@contextmanager
def _bind_rbac(compiled: CompiledRbac) -> Iterator[None]:
    with ExitStack() as stack:
        stack.enter_context(use_policy(compiled.policy))
        stack.enter_context(use_attributes(compiled.attributes))
        yield


SLA_NO_SHADOW = (
    "an SLA version decides no access: the impact report lists every clock and day that "
    "changes, and a promoted version applies only to work items created after it"
)


def sla_value(compiled: CompiledValue) -> CompiledSla:
    if not isinstance(compiled, CompiledSla):
        raise DomainMismatchError(ConfigDomainId.SLA.value)
    return compiled


def _sla_suites(suites: SuiteSet) -> tuple[sla_suite.SlaSuite, ...]:
    if suites.domain is not ConfigDomainId.SLA:
        raise DomainMismatchError(ConfigDomainId.SLA.value)
    return tuple(s for s in suites.suites if isinstance(s, sla_suite.SlaSuite))


class SlaSpec(ConfigDomainSpec):
    """SLA policies and vulnerability days (FT-040). Owner: the owner team of
    ``VIBESOAR_CONFIG_OWNER_GROUP`` (the CISO office until a SOC operations team exists,
    as ADR 0024 M1)."""

    domain = ConfigDomainId.SLA
    documents = SLA_DOCUMENTS
    people_impact = False
    shadow = NotApplicable(SLA_NO_SHADOW)

    def compile(self, documents: Mapping[str, bytes]) -> CompiledValue:
        return sla_compiler.compile_sla(documents)

    def load(self, text: str | bytes) -> CompiledValue:
        return sla_compiler.load_compiled(text)

    def baseline(self) -> CompiledValue:
        return sla_compiler.compile_baseline()

    def baseline_documents(self) -> dict[str, bytes]:
        return sla_compiler.baseline_documents()

    def guardrails(self, compiled: CompiledValue) -> GuardrailRun:
        """SLA1 to SLA6 run on every compile and load; there is no grid to sweep beyond
        them. Counted as one decision per guardrail."""
        refusals = sla_check(sla_value(compiled))
        return GuardrailRun(
            decisions=len(SLA_GUARDRAILS),
            failure_count=len(refusals),
            failures=tuple(r.to_failure() for r in refusals[:200]),
        )

    def load_suites(self, files: Mapping[str, bytes]) -> SuiteSet:
        return SuiteSet(self.domain, sla_suite.load_suites(files))

    def run_suites(
        self, compiled: CompiledValue, suites: SuiteSet, *, pinned_only: bool = False
    ) -> SuiteRun:
        result = sla_suite.run_suites(
            sla_value(compiled), _sla_suites(suites), pinned_only=pinned_only
        )
        return SuiteRun(
            result.cases_total,
            result.passed_case_ids,
            tuple(CaseOutcome(f.case_id, f.reason) for f in result.failures),
        )

    def compare_suites(self, prod: SuiteSet, candidate: SuiteSet) -> SuiteDiff:
        found = sla_suite.compare_suites(_sla_suites(prod), _sla_suites(candidate))
        return SuiteDiff(found.removed_case_ids, found.changed_case_ids)

    def structural_diff(self, before: CompiledValue, after: CompiledValue) -> list[ImpactDiffLine]:
        return sla_impact.structural_diff(sla_value(before), sla_value(after))

    def bind(self, compiled: CompiledValue) -> AbstractContextManager[None]:
        return _bind_sla(sla_value(compiled))


@contextmanager
def _bind_sla(compiled: CompiledSla) -> Iterator[None]:
    with use_sla(compiled):
        yield


def diff_report(
    spec: ConfigDomainSpec,
    *,
    impact_id: str,
    version: int,
    against_version: int,
    before: CompiledValue,
    after: CompiledValue,
    now: datetime,
    extra_lines: Sequence[ImpactDiffLine] = (),
    shadow_coverage: ShadowCoverage | None = None,
) -> AccessImpact:
    """The impact report of a domain whose ``people_impact`` is ``False``: the structural
    diff alone, hashed like RBAC's (``impact.report_sha256``). ``extra_lines``: what the
    caller read from the database for the domain (``detection``: the 30-day replay of the
    standing rules and the active suppressions the candidate puts outside its guardrails,
    ADR 0025 S1), listed after the structural diff and counted the same way. ``wider``
    when a line widens (the gate then needs the owner approval), ``narrower`` when one
    narrows; nobody is a gainer or a loser, and ``directorySyncedAt`` is the computing time (no
    directory read). ``shadow_coverage``: what a ``lint`` shadow report read (AN-074),
    hashed with the report."""
    lines = [*spec.structural_diff(before, after), *extra_lines]
    fields: dict[str, object] = {
        "id": impact_id,
        "domain": spec.domain.value,
        "version": version,
        "againstVersion": against_version,
        "directorySyncedAt": now.isoformat(),
        "computedAt": now.isoformat(),
        "diff": [d.model_dump(mode="json", by_alias=True) for d in rbac_impact.capped_diff(lines)],
        "people": [],
        "totals": ImpactTotals(people_gaining=0, people_losing=0).model_dump(
            mode="json", by_alias=True
        ),
        "wider": any(d.direction is not ImpactDirection.NARROWER for d in lines),
        "narrower": any(d.direction is not ImpactDirection.WIDER for d in lines),
    }
    if shadow_coverage is not None:
        fields["shadowCoverage"] = shadow_coverage.model_dump(mode="json", by_alias=True)
    fields["reportSha256"] = rbac_impact.report_sha256(fields)
    return AccessImpact.model_validate(fields)


_SPECS: tuple[ConfigDomainSpec, ...] = (RbacSpec(), SlaSpec())


def _package_specs() -> tuple[ConfigDomainSpec, ...]:
    """The domains whose code lives in a package that depends on this one: imported here,
    when the registry is first read, so neither package imports the other at import time.
    The apps that load every domain (the API, the worker) depend on each such package."""
    from vibesoar_compliance.config.spec import ComplianceSpec
    from vibesoar_compliance.privacy.spec import PrivacySpec
    from vibesoar_policy.config.connectors.spec import ConnectorsSpec
    from vibesoar_policy.config.detection.spec import DetectionSpec
    from vibesoar_policy.config.insider.spec import InsiderSpec
    from vibesoar_policy.config.lint.spec import LintSpec
    from vibesoar_policy.config.response.spec import ResponseSpec

    return (
        ComplianceSpec(),
        ConnectorsSpec(),
        DetectionSpec(),
        ResponseSpec(),
        PrivacySpec(),
        InsiderSpec(),
        LintSpec(),
    )


@cache
def _by_domain() -> Mapping[ConfigDomainId, ConfigDomainSpec]:
    """Every domain's spec. A value of the contract without a spec fails at import of the
    pipeline."""
    found = {spec.domain: spec for spec in (*_SPECS, *_package_specs())}
    missing = [d.value for d in ConfigDomainId if d not in found]
    if missing:
        msg = f"no ConfigDomainSpec for {missing}"
        raise RuntimeError(msg)
    return found


def spec_for(domain: ConfigDomainId) -> ConfigDomainSpec:
    return _by_domain()[domain]


def specs() -> Sequence[ConfigDomainSpec]:
    """Every domain, RBAC first (``ConfigDomainId`` order)."""
    by_domain = _by_domain()
    return [by_domain[d] for d in ConfigDomainId]


RBAC: ConfigDomainSpec = _SPECS[0]
"""Not ``spec_for``: the registry is read on first use, never while this module loads."""
