"""The ``lint`` version a request or job lints with (AN-074), and its fail-closed readers.

``active_lint()`` is a ``ContextVar``: ``None`` while no ``lint`` version is loaded in this
process. The configuration runtime binds the PROD version for every request and job with
:func:`use_lint` (``LintSpec.bind``). ``lint`` is a scoped domain: while it has nothing
loadable, only what needs it is refused, and its readers say so instead of linting without
the bank's rules:

- :func:`promotion_rules` is what a content promotion gate reads (notebooks, legacy flows,
  connector content: AN-071). Without a loaded version it answers
  :class:`BankRulesUnavailable` (``lint_config_unavailable``) and the gate refuses: content
  is never promoted past rules nobody could check;
- :func:`display_rules` is what sync and the editor read. Without a loaded version they
  still show the KNOTS findings, with the degraded note ``bank_rules_unavailable``, instead
  of failing the whole page.

A test binds a version of its own, for example ``use_lint(compile_baseline())``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Final

from knots.lint import RuleSet

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import ConfigDomainUnavailableError, check
from vibesoar_policy.config.lint.compiled import CompiledLint

LINT_UNAVAILABLE: Final = "lint_config_unavailable"
"""The refusal of a content promotion while the bank's rules cannot load."""
BANK_RULES_DEGRADED: Final = "bank_rules_unavailable"
"""The note of sync and the editor while the bank's rules cannot load: only the KNOTS rules
ran (an i18n key of the web, never free text)."""

_ACTIVE: ContextVar[CompiledLint | None] = ContextVar("vibesoar_lint_active", default=None)


def active_lint() -> CompiledLint | None:
    """The loaded ``lint`` version, or ``None``: nothing decides (fail closed). Raises
    inside a job while the domain is down (AN-049)."""
    check(ConfigDomainId.LINT)
    return _ACTIVE.get()


@contextmanager
def use_lint(compiled: CompiledLint) -> Iterator[CompiledLint]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)


@dataclass(frozen=True)
class BankRulesUnavailable:
    """The bank's rules cannot be read in this request or job."""

    reason: str = LINT_UNAVAILABLE


@dataclass(frozen=True)
class DisplayRules:
    """What sync and the editor lint with: the bank's rules, or ``None`` and the note."""

    rules: RuleSet | None
    degraded: str | None = None
    version_sha256: str | None = None
    """The compiled hash of the bank's version the findings came from."""


def _loaded() -> CompiledLint | None:
    try:
        return active_lint()
    except ConfigDomainUnavailableError:
        return None


def promotion_rules() -> tuple[RuleSet, str] | BankRulesUnavailable:
    """The bank's rules and their version's compiled hash, or the refusal."""
    compiled = _loaded()
    if compiled is None:
        return BankRulesUnavailable()
    return compiled.rule_set, compiled.sha256()


def display_rules() -> DisplayRules:
    compiled = _loaded()
    if compiled is None:
        return DisplayRules(None, BANK_RULES_DEGRADED)
    return DisplayRules(compiled.rule_set, None, compiled.sha256())
