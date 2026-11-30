"""The bank's own lint rules as the content lint's source (AN-071 with AN-074).

``setup(app)`` (the API's start, by convention) installs :class:`BankRules`: the ``lint``
configuration domain's loaded version (``vibesoar_policy.config.lint.active``), which the
configuration runtime binds for every request. This is the one place that reads that
domain for the content lint, and the one place that maps AN-074's
``BankRulesUnavailable`` to ``content_lint.rules.BankRulesUnavailableError``: the gates
then refuse ``lint_config_unavailable`` (fail closed).

It is a package of its own, imported by nothing but the API's start, so no worker job
reaches the lint domain's reader through the life cycles (AN-074's
``apps/worker/tests/config_loading/test_domain_scope.py``); a process that never installs
it refuses every promotion (``content_lint.rules.Unconfigured``).
"""

from fastapi import FastAPI

from vibesoar_api.content_lint.rules import (
    KNOTS_RULES_SHA256,
    ActiveRules,
    BankRulesUnavailableError,
    combined_sha256,
    install,
)
from vibesoar_contracts.lint import BANK_RULES_UNAVAILABLE
from vibesoar_policy.config.lint import active as bank


class BankRules:
    """The bank's own rules of the ``lint`` domain (AN-074), as the runtime binds them."""

    def promotion_rules(self) -> ActiveRules:
        found = bank.promotion_rules()
        if isinstance(found, bank.BankRulesUnavailable):
            raise BankRulesUnavailableError(found.reason)
        rule_set, version_sha256 = found
        return ActiveRules(extra=rule_set, sha256=combined_sha256(version_sha256))

    def display_rules(self) -> ActiveRules:
        shown = bank.display_rules()
        if shown.rules is None or shown.version_sha256 is None:
            note = shown.degraded or BANK_RULES_UNAVAILABLE
            return ActiveRules(extra=None, sha256=KNOTS_RULES_SHA256, note=note)
        return ActiveRules(extra=shown.rules, sha256=combined_sha256(shown.version_sha256))


def setup(app: FastAPI) -> None:
    del app
    install(BankRules())


__all__ = ["BankRules", "setup"]
