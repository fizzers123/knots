"""The migration path from the ``sla_policies`` table to the ``sla`` domain (FT-040).

Before configuration, the rows of ``sla_policies`` decided every SLA clock, and an
installation could have changed them. The domain must not change that silently:

- :func:`table_value` compiles the rows into the value they decided, with the choice
  KNOTS made (``incident-*`` for incidents, ``request-*`` for every other type, a policy of
  neither family as fallback, the first by id) and the vulnerability days of the code;
- :func:`matches_baseline`: the rows decide exactly what the shipped baseline decides; only
  then is the baseline activated as version 1 on its own (``ensure_baseline``). Otherwise
  (other rows, or none: no clocks at all) the activation is held and the table keeps
  deciding;
- :func:`table_documents` writes the rows as ``config/sla`` documents, for the bank to
  review and commit, and ``vs-config adopt`` then activates that commit as version 1
  (it must compile to exactly :func:`table_value`, so nothing changes on that day either).
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_policy.config.sla.compiled import CompiledSla, Policy, Target
from vibesoar_policy.config.sla.compiler import baseline_documents, compile_baseline, compile_sla
from vibesoar_policy.config.sla.vocabulary import PRIORITY_ORDER, REQUIRED_TYPES

INCIDENT_FAMILY = "incident-"
REQUEST_FAMILY = "request-"


@dataclass(frozen=True)
class TableRow:
    """One valid row of ``sla_policies`` (rows whose targets do not parse never decided)."""

    id: str
    name: str
    priority: Priority
    targets: tuple[Target, ...]


def _rank(policy_id: str, ticket_type: TicketType) -> int | None:
    own = INCIDENT_FAMILY if ticket_type is TicketType.INCIDENT else REQUEST_FAMILY
    if policy_id.startswith(own):
        return 0
    if policy_id.startswith((INCIDENT_FAMILY, REQUEST_FAMILY)):
        return None
    return 1


def _choice(rows: Sequence[TableRow], ticket_type: TicketType, priority: Priority) -> str | None:
    ranked = sorted(
        (rank, row.id)
        for row in rows
        if row.priority is priority and (rank := _rank(row.id, ticket_type)) is not None
    )
    return ranked[0][1] if ranked else None


def table_value(rows: Iterable[TableRow]) -> CompiledSla:
    """What the rows decided, as a compiled value (not yet checked by the guardrails)."""
    listed = sorted(rows, key=lambda r: r.id)
    baseline = compile_baseline()
    return CompiledSla(
        policies={
            r.id: Policy(id=r.id, name=r.name, priority=r.priority, targets=r.targets)
            for r in listed
        },
        assignments={t: {p: _choice(listed, t, p) for p in PRIORITY_ORDER} for t in REQUIRED_TYPES},
        host_days_table=baseline.host_days_table,
        severity_days_table=baseline.severity_days_table,
    )


def matches_baseline(rows: Iterable[TableRow]) -> bool:
    """The rows decide exactly what the shipped baseline decides. An empty table decided
    that no work item has an SLA clock, which is not the baseline either: the activation
    is held then too, so the day the domain is merged changes no clock anywhere."""
    listed = list(rows)
    return bool(listed) and table_value(listed).sha256() == compile_baseline().sha256()


def _target(target: Target) -> str:
    extra = ", businessHours: true" if target.business_hours else ""
    return f"      - {{ name: {target.name}, minutes: {target.minutes}{extra} }}"


def table_documents(rows: Iterable[TableRow]) -> dict[str, bytes]:
    """The rows as the three ``config/sla`` documents (the vulnerability days of the
    shipped baseline). They compile to :func:`table_value` when the rows pass the schema
    and the guardrails; otherwise ``compile_sla`` names what the bank must decide."""
    value = table_value(rows)
    policies = [
        "# KNOTS SLA policies, domain sla, schema 1: written from this installation's",
        "# sla_policies table by vs-config sla-export (FT-040).",
        "schemaVersion: 1",
        "policies:",
    ]
    for policy in value.policies.values():
        policies += [
            f"  {policy.id}:",
            f"    name: {policy.name}",
            f"    priority: {policy.priority.value}",
            "    targets:",
            *(_target(t) for t in policy.targets),
        ]
    assignments = [
        "# KNOTS SLA assignments, domain sla, schema 1: the choice this installation's",
        "# sla_policies table made (FT-040).",
        "schemaVersion: 1",
        "ticketTypes:",
    ]
    for ticket_type, row in value.assignments.items():
        cells = ", ".join(f"{p.value}: {row[p] or 'null'}" for p in PRIORITY_ORDER)
        assignments.append(f"  {ticket_type.value}: {{ {cells} }}")
    vulnerability = baseline_documents()["vulnerability"]
    return {
        "assignments": ("\n".join(assignments) + "\n").encode(),
        "policies": ("\n".join(policies) + "\n").encode(),
        "vulnerability": vulnerability,
    }


def adoptable(documents: dict[str, bytes], rows: Iterable[TableRow]) -> CompiledSla:
    """The documents of a commit, compiled, when they decide exactly what the rows did.
    Raises ``ConfigRefusedError`` (schema, guardrails) or ``ValueError`` (they differ)."""
    compiled = compile_sla(documents)
    if compiled.sha256() != table_value(rows).sha256():
        msg = "the documents decide something else than the sla_policies table"
        raise ValueError(msg)
    return compiled
