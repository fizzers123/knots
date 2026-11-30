"""The guardrails of the ``response`` domain, RSP1 to RSP3, one function each (code).

Each returns the refusals it finds, with a schema path, a reason code and its guardrail;
never the value that broke it. :func:`check_compiled` runs all of them; the compiler, the
loader (``load_compiled``) and the sync call it, so no process uses a value that breaks
one (G16).

- **RSP1 one document per playbook**: a document's name is its ``playbookId``
  (``document_not_its_playbook``), so a playbook has at most one set of values;
- **RSP2 plain values**: a string is one line and never a placeholder (``{{``), a list
  holds strings, integers or booleans: nothing in a value is evaluated
  (``config_value_not_allowed``);
- **RSP3 the names with a meaning in code keep that meaning** (``config_value_outside_ceiling``):
  ``<name>Limit`` and ``<name>Days`` are integers of at least 1, ``approvalFromRisk`` is a
  risk class, ``excludedServiceTiers`` a list of service tiers, each once.

The playbook's own bounds (its ``configuration`` schema) and the action kinds' ceilings are
checked by the worker, where the playbook and the catalog are, before any step starts.
"""

from collections.abc import Callable

from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason
from vibesoar_policy.config.response.compiled import CompiledResponse, ConfigValue
from vibesoar_policy.config.response.vocabulary import (
    APPROVAL_FROM_RISK,
    DAYS_SUFFIX,
    EXCLUDED_SERVICE_TIERS,
    LIMIT_SUFFIX,
    MAX_TEXT,
)

R = RefusalReason
G = DomainGuardrail


def _path(playbook_id: str, key: str | None = None) -> str:
    return playbook_id if key is None else f"{playbook_id}.values.{key}"


def one_document_per_playbook(compiled: CompiledResponse) -> list[Refusal]:
    """RSP1."""
    return [
        Refusal(name, R.DOCUMENT_NOT_ITS_PLAYBOOK, domain_guardrail=G.RSP1)
        for name, values in compiled.playbooks.items()
        if values.playbook_id != name
    ]


def _plain(value: ConfigValue) -> bool:
    items = value if isinstance(value, tuple) else (value,)
    for item in items:
        if isinstance(item, str) and (
            len(item) > MAX_TEXT or "{{" in item or "}}" in item or "\n" in item
        ):
            return False
    return True


def plain_values(compiled: CompiledResponse) -> list[Refusal]:
    """RSP2."""
    return [
        Refusal(_path(name, key), R.CONFIG_VALUE_NOT_ALLOWED, domain_guardrail=G.RSP2)
        for name, values in compiled.playbooks.items()
        for key, value in values.values.items()
        if not _plain(value)
    ]


def _positive(value: ConfigValue) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _meaning_holds(key: str, value: ConfigValue) -> bool:
    if key.endswith((LIMIT_SUFFIX, DAYS_SUFFIX)):
        return _positive(value)
    if key == APPROVAL_FROM_RISK:
        return isinstance(value, str) and value in {r.value for r in RiskClass}
    if key == EXCLUDED_SERVICE_TIERS:
        tiers = {t.value for t in ServiceCriticality}
        return (
            isinstance(value, tuple)
            and all(isinstance(v, str) and v in tiers for v in value)
            and len(set(value)) == len(value)
        )
    return True


def meaning_in_code(compiled: CompiledResponse) -> list[Refusal]:
    """RSP3."""
    return [
        Refusal(_path(name, key), R.CONFIG_VALUE_OUTSIDE_CEILING, domain_guardrail=G.RSP3)
        for name, values in compiled.playbooks.items()
        for key, value in values.values.items()
        if not _meaning_holds(key, value)
    ]


GUARDRAILS: tuple[Callable[[CompiledResponse], list[Refusal]], ...] = (
    one_document_per_playbook,
    plain_values,
    meaning_in_code,
)


def check_compiled(compiled: CompiledResponse) -> list[Refusal]:
    found: list[Refusal] = []
    for guardrail in GUARDRAILS:
        found.extend(guardrail(compiled))
    return found
