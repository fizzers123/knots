"""The configuration domains each worker job needs (AN-049, NFR-12).

Every job needs RBAC and every domain outside ``scope.SCOPED``. :data:`NEEDS` names, by
task name, which of the scoped domains (``sla``, ``compliance``, ``privacy``, ``insider``)
the job reads. While a scoped domain has nothing loadable, only the jobs that name it are
refused; every other job runs with the domain fenced off (a reader of it raises).

**Fail closed:** a task that is not in the table needs every domain (:func:`needs_of`
answers ``None``). A new task is therefore refused during any outage until it is listed
here, with the reason next to it.

The table was checked by hand per task (2026-11-21): the readers are ``active_sla()``
(``vibesoar_worker.detection.sla``, ``vibesoar_worker.vulnerability.decision_spec``,
``vibesoar_policy.sla.vulnerability_sla_days`` behind ``strictest`` and
``vulnerability_due_at``) and ``active_insider()`` (``vibesoar_worker.insider.tasks``).
No worker job reads ``active_compliance()`` or ``active_privacy()`` (a test walks the
imports). The import chains over-state some needs (``vibesoar_api.tickets.stubs`` imports
the insider case routes); the table names what a job really reads, and the fence catches
a mistake.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from vibesoar_contracts.config import ConfigDomainId

SLA: Final = frozenset({ConfigDomainId.SLA})
INSIDER: Final = frozenset({ConfigDomainId.INSIDER})
NONE: Final[frozenset[ConfigDomainId]] = frozenset()


@dataclass(frozen=True)
class Declaration:
    """The scoped domains some tasks read, and why."""

    tasks: tuple[str, ...]
    needs: frozenset[ConfigDomainId]
    reason: str


DECLARATIONS: Final[tuple[Declaration, ...]] = (
    Declaration(
        (
            "procrastinate.builtin_tasks.remove_old_jobs",
            "builtin:procrastinate.builtin_tasks.remove_old_jobs",
        ),
        NONE,
        "Procrastinate's own clean-up of finished jobs: the queue's tables only.",
    ),
    Declaration(
        ("vibesoar.actions.execute_run",),
        NONE,
        (
            "An action run calls a connector (or a notebook act) and records the outcome; it "
            "opens no work item and starts no clock. Containment keeps running in an outage."
        ),
    ),
    Declaration(
        (
            "scan_attachment",
            "vibesoar.attachments.scan_attachment",
        ),
        NONE,
        "The attachment scan: a file, its verdict, the sandbox. No SLA, no case.",
    ),
    Declaration(
        (
            "vibesoar.canary.schedule",
            "vibesoar.canary.watch",
            "vibesoar.canary.advance",
        ),
        SLA,
        (
            "Canary runs inject test signals, and detection opens test incidents with clocks. "
            "A record canary's advance (AN-104) is the watch's advance in a job of its own, "
            "so it keeps the watch's needs."
        ),
    ),
    Declaration(
        ("vibesoar.canary.integrity",),
        NONE,
        "The integrity sweep compares tags and teams of work items; it starts no clock.",
    ),
    Declaration(
        ("vibesoar.notebooks.gold_equivalence",),
        NONE,
        "Gold equivalence compares notebook Gold with the built-in tables.",
    ),
    Declaration(
        (
            "vibesoar.connectors.run_tests",
            "vibesoar.connectors.run_scenarios",
        ),
        SLA,
        (
            "Connector tests and scenarios replay recorded wire logs through the intake, which "
            "may open work items: SLA, the stricter reading."
        ),
    ),
    Declaration(
        (
            "vibesoar.cti.advisories",
            "vibesoar.cti.advisories.now",
        ),
        SLA,
        "Advisories open vulnerability work items with their SLA (cti_advisories.sync).",
    ),
    Declaration(
        (
            "vibesoar.cti.indicators",
            "vibesoar.cti.indicators.now",
        ),
        NONE,
        "Indicators are read into the CTI store; no work item, no clock.",
    ),
    Declaration(
        ("vibesoar.detection.poll",),
        SLA,
        "The detection poll opens incidents with their SLA clocks (detection.store).",
    ),
    Declaration(
        (
            "vibesoar.enrichment.enrich_ticket",
            "vibesoar.enrichment.sweep",
        ),
        SLA,
        (
            "Enrichment links a ticket's services and sets a vulnerability's due date from the "
            "strictest host (inventory.store.link_ticket_services)."
        ),
    ),
    Declaration(
        ("vibesoar.exceptions.sweep",),
        NONE,
        "The exceptions sweep expires risk exceptions by their stored end date.",
    ),
    Declaration(
        (
            "vibesoar.firewall.assess_changes",
            "vibesoar.firewall.project",
            "vibesoar.firewall.select_rules",
            "vibesoar.firewall.select_rules_periodic",
        ),
        NONE,
        "Firewall change risk and rule recertification decisions: no SLA reader.",
    ),
    Declaration(
        (
            "vibesoar.decisions.detection",
            "vibesoar.decisions.firewall_policy",
            "vibesoar.decisions.identity",
            "vibesoar.decisions.ueba",
        ),
        NONE,
        "Decision points of these capabilities have no SLA reader in their defaults.",
    ),
    Declaration(
        (
            "vibesoar.decisions.ticketing",
            "vibesoar.decisions.sweep",
        ),
        SLA,
        (
            "Ticketing holds vulnerability_priority, whose KNOTS default reads the SLA days; the "
            "sweep decides every point."
        ),
    ),
    Declaration(
        ("vibesoar.flows.replay",),
        SLA,
        "A shadow replay decides recorded inputs again, defaults included.",
    ),
    Declaration(
        ("vibesoar.flows.automations",),
        SLA,
        "Automations start and advance playbooks; the built-in ones set due dates.",
    ),
    Declaration(
        ("vibesoar.flows.content_tests_expire",),
        NONE,
        "Expiring content tests is a date comparison on stored rows.",
    ),
    Declaration(
        ("vibesoar.flows.reprocess",),
        SLA,
        "Reprocessing runs Bronze through the intake and detection again (incidents).",
    ),
    Declaration(
        (
            "vibesoar.flows.run_scenarios",
            "vibesoar.flows.run_test_pipeline",
            "vibesoar.flows.test_pending",
            "vibesoar.flows.test_pipeline_periodic",
            "vibesoar.flows.test_version",
        ),
        SLA,
        (
            "Content tests, scenarios and the test pipeline run the intake, the decisions with "
            "their defaults and the service linker."
        ),
    ),
    Declaration(
        ("vibesoar.insider.retention",),
        INSIDER,
        "The insider retention sweep plans with the insider version (active_insider()).",
    ),
    Declaration(
        ("vibesoar.insider.reveals",),
        NONE,
        "Ending reveals compares the stored expiry; it must keep running in an outage.",
    ),
    Declaration(
        (
            "vibesoar.inventory.sync",
            "vibesoar.inventory.sync_periodic",
        ),
        NONE,
        "The CMDB sync writes services and hosts; it sets no due date.",
    ),
    Declaration(
        (
            "vibesoar.layers.reconcile",
            "vibesoar.layers.ship",
            "vibesoar.layers.partitions",
            "vibesoar.layers.seal",
        ),
        NONE,
        "Layer shipping and reconciling copy Bronze, Silver and Gold rows.",
    ),
    Declaration(
        (
            "vibesoar.notebooks.run_scenarios",
            "vibesoar.notebooks.run_test_pipeline",
            "vibesoar.notebooks.run_tests",
            "vibesoar.notebooks.test_version",
        ),
        SLA,
        "Notebook tests, scenarios and pipelines run the same machinery as the flows'.",
    ),
    Declaration(
        ("vibesoar.playbooks.advance",),
        SLA,
        "The built-in vulnerability playbook sets the due date (vulnerability_due_at).",
    ),
    Declaration(
        (
            "vibesoar.signals.poll",
            "vibesoar.signals.ingest_reported",
        ),
        SLA,
        "Signal intake opens incidents through detection (detection.signals).",
    ),
    Declaration(
        ("vibesoar.signals.phishing_triage_notes",),
        NONE,
        "Phishing triage notes are system notes on existing tickets.",
    ),
    Declaration(
        ("vibesoar.silver.run_batch",),
        SLA,
        (
            "A Silver batch that kept failing, run again from the queue; Silver canaries open "
            "test incidents through detection."
        ),
    ),
    Declaration(
        ("vibesoar.signals.purge",),
        NONE,
        "Purging signals by their retention date.",
    ),
    Declaration(
        ("vibesoar.stalled_jobs.recover",),
        NONE,
        "The stalled-job recovery works on the queue's tables only.",
    ),
    Declaration(
        ("vibesoar.suppressions.sweep",),
        NONE,
        "The suppression sweep expires suppressions (detection, an unscoped domain).",
    ),
    Declaration(
        (
            "vibesoar.ueba.score_users",
            "vibesoar.ueba.score_users_hourly",
        ),
        NONE,
        "UEBA scores users from signals and identity data.",
    ),
    Declaration(
        (
            "vibesoar.vulnerability.prioritise",
            "vibesoar.vulnerability.project",
        ),
        SLA,
        (
            "Vulnerability priority requests decisions (severity default) and projects them onto "
            "the work item's SLA clocks."
        ),
    ),
)
"""Each task's declaration with the reason next to it, checked by hand per task."""

NEEDS: Final[Mapping[str, frozenset[ConfigDomainId]]] = MappingProxyType(
    {task: declaration.needs for declaration in DECLARATIONS for task in declaration.tasks}
)
"""The scoped domains each task reads, by task name. Not listed: every domain."""


def needs_of(task_name: str | None) -> frozenset[ConfigDomainId] | None:
    """The scoped domains a job of ``task_name`` needs; ``None``: not declared, so every
    domain (fail closed). A job without a task name (a test's bare context) is undeclared."""
    if task_name is None:
        return None
    return NEEDS.get(task_name)


__all__ = ["NEEDS", "needs_of"]
