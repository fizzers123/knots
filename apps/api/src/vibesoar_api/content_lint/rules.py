"""The rule set the lint runs with, and the seam for a bank's own rules (AN-074).

:class:`RuleSource` gives two rule sets:

- ``promotion_rules()``: what the gate lints with. KNOTS's rules and the bank's active rule
  set; :class:`BankRulesUnavailableError` when the bank's rules cannot be read, and then every
  promotion is refused (``lint_config_unavailable``, fail closed).
- ``display_rules()``: what the sync and the capability page show. Without the bank's
  rules when they cannot be read, with the note ``bank_rules_unavailable``.

The API installs :class:`vibesoar_api.content_lint_bank.BankRules` at start: the ``lint``
configuration domain of AN-074 (``vibesoar_policy.config.lint.active``), the version the
configuration runtime binds for the request. Its ``promotion_rules()`` answers
``BankRulesUnavailable`` while no ``lint`` version is loaded (before the domain's
activation too: nothing decides without it), mapped there, in that one place, to
:class:`BankRulesUnavailableError`. It lives in its own package so that no worker job
imports the lint domain's reader (AN-074's ``test_domain_scope``). Until it is installed
the source is :class:`Unconfigured`, which refuses every promotion (fail closed). A bank's
findings enter the gate exactly as KNOTS's do (``knots.lint.lint(content, extra)``), and
its rules are waivable. :class:`KnotsOnly` is KNOTS's rules alone (tests).

:data:`KNOTS_RULES_SHA256` names the KNOTS rule set: the rules' ids, severities, waivable
flags, titles and fixes, and the source of the engine itself, so a KNOTS release that
changes a check gives every stored result a stale rule hash and the gate lints again.
"""

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from typing import Final, Protocol

from knots.lint import KNOTS_RULES, RuleSet

from vibesoar_contracts.lint import BANK_RULES_UNAVAILABLE, LINT_CONFIG_UNAVAILABLE


class BankRulesUnavailableError(Exception):
    """The bank's active lint rule set cannot be read or verified."""

    def __init__(self, reason: str = LINT_CONFIG_UNAVAILABLE) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ActiveRules:
    """One rule set: the bank's rules (``None`` for KNOTS's alone), the hash of the whole
    set, and the note of a set shown without the bank's rules."""

    extra: RuleSet | None
    sha256: str
    note: str | None = None


class RuleSource(Protocol):
    def promotion_rules(self) -> ActiveRules: ...

    def display_rules(self) -> ActiveRules: ...


def _engine_sources() -> Iterator[tuple[str, bytes]]:
    folder = resources.files("knots.lint")
    for item in sorted(folder.iterdir(), key=lambda f: f.name):
        if item.name.endswith(".py"):
            yield item.name, item.read_bytes()


def knots_rules_sha256() -> str:
    rules = [
        {
            "id": r.id,
            "severity": r.severity.value,
            "waivable": r.waivable,
            "title": r.title,
            "fix": r.fix,
            "example": r.example,
            "aliases": list(r.aliases),
        }
        for r in KNOTS_RULES.rules
    ]
    digest = hashlib.sha256(json.dumps(rules, sort_keys=True).encode())
    for name, data in _engine_sources():
        digest.update(f"\n{name}\0".encode())
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


KNOTS_RULES_SHA256: Final = knots_rules_sha256()


def combined_sha256(bank_sha256: str) -> str:
    """The hash of KNOTS's rules together with a bank rule set's compiled hash."""
    return hashlib.sha256(f"{KNOTS_RULES_SHA256}\n{bank_sha256}".encode()).hexdigest()


KNOTS_ONLY: Final = ActiveRules(extra=None, sha256=KNOTS_RULES_SHA256)


class KnotsOnly:
    """KNOTS's rules alone: the source until the ``lint`` config domain is wired."""

    def promotion_rules(self) -> ActiveRules:
        return KNOTS_ONLY

    def display_rules(self) -> ActiveRules:
        return KNOTS_ONLY


class Unconfigured:
    """The source of a process where no bank source was installed: the bank's rules are
    unavailable, so every promotion is refused (fail closed) and the sync shows KNOTS's
    findings with the note. The API installs the ``lint`` domain's source at start
    (``vibesoar_api.content_lint_bank``); the worker never does, and never promotes."""

    def promotion_rules(self) -> ActiveRules:
        raise BankRulesUnavailableError(LINT_CONFIG_UNAVAILABLE)

    def display_rules(self) -> ActiveRules:
        return ActiveRules(extra=None, sha256=KNOTS_RULES_SHA256, note=BANK_RULES_UNAVAILABLE)


class _Holder:
    source: RuleSource = Unconfigured()


def rule_source() -> RuleSource:
    return _Holder.source


def install(source: RuleSource) -> None:
    """The process's source from now on (the API's start: ``vibesoar_api.content_lint_bank``)."""
    _Holder.source = source


@contextmanager
def using(source: RuleSource) -> Iterator[RuleSource]:
    """Run with another rule source (tests)."""
    previous = _Holder.source
    _Holder.source = source
    try:
        yield source
    finally:
        _Holder.source = previous


def promotion_rules() -> ActiveRules:
    return rule_source().promotion_rules()


def display_rules() -> ActiveRules:
    """Never raises: without the bank's rules and with the note when they are unavailable."""
    try:
        return rule_source().display_rules()
    except BankRulesUnavailableError:
        return ActiveRules(extra=None, sha256=KNOTS_RULES_SHA256, note=BANK_RULES_UNAVAILABLE)


__all__ = [
    "KNOTS_ONLY",
    "KNOTS_RULES_SHA256",
    "ActiveRules",
    "BankRulesUnavailableError",
    "KnotsOnly",
    "RuleSource",
    "Unconfigured",
    "combined_sha256",
    "display_rules",
    "install",
    "promotion_rules",
    "rule_source",
    "using",
]
