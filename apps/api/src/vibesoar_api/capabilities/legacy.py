"""The legacy mapping: which notebook continues a flow, a connector or a connector's action
(ADR 0021, ND13 to ND15, the redirects of NB-070).

Pure rules over today's rows, so the page and the redirects answer before the cut-over,
when no notebook exists yet:

- a flow that has already moved names its notebook itself (``flows.capability_id``,
  ``notebook_kind``, ``notebook_stem``, migration 0027);
- a decision flow becomes ``<its point's capability>/decide-<point>`` (NB7,
  ``DECISION_POINT_STAGES``), for example ``detection/decide-detection-rules``;
- a normalise flow of a source becomes ``<the source's home>/silver-<source>``; the
  portal's is ``detection/silver-portal`` (ND14);
- an enrich flow becomes ``<the source's home>/enrich-<name>``; the CMDB flow
  ``cmdb-service-context`` is ``ticketing/enrich-service-context`` (ND14);
- a connector becomes ``<home>/bronze-<id>`` (its intake) when its definition reads
  events or inventory, else ``<home>/bronze-<id>-requests``; its requests notebook exists
  when it answers query kinds;
- an action becomes ``<home>/act-<source>-<action>`` (ND15).

The home capability of a source is the contract's (``CapabilityContract.home_sources``,
NB2). A code connector (``cyberark``, ``entra-pim``, ``portal``, K3) has no notebook. Every
id is validated against the contract's patterns (``LegacyMapping``) before it is used: an
id that does not fit is no mapping at all.
"""

from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DECISION_POINT_STAGES, DecisionPoint, FlowStage
from vibesoar_contracts.notebooks import (
    REQUESTS_SUFFIX,
    LegacyMapping,
    NotebookKind,
    act_stem,
    notebook_id,
)

PORTAL: Final = "portal"
PORTAL_HOME: Final = Capability.DETECTION
"""ND14: ``capabilities/detection/silver-portal.ipynb`` (no Bronze: the portal is code)."""
ENRICH_STEMS: Final[dict[str, str]] = {"cmdb-service-context": "enrich-service-context"}
"""ND14: enrich flows whose notebook has its own name."""

LEGACY_FLOW_IDS: Final[dict[str, str]] = {
    "detection/decide-detection-rules": "simple-detection",
    "detection/decide-phishing-triage": "simple-phishing-triage",
    "firewall_policy/decide-firewall-change-risk": "simple-firewall-risk",
    "firewall_policy/decide-firewall-recertification": "simple-firewall-recert",
    "identity/decide-identity-jml": "simple-jml",
    "identity/decide-identity-sod": "simple-sod",
    "ticketing/decide-vulnerability-priority": "simple-vuln-priority",
    "ueba/decide-sample-score": "simple-sample-score",
    "ueba/decide-ueba-user-risk": "simple-ueba",
    "ticketing/enrich-service-context": "cmdb-service-context",
    "detection/silver-defender-office": "defender-office",
    "detection/silver-defender-xdr": "defender-xdr",
    "detection/silver-dlp-gateway": "dlp-gateway",
    "detection/silver-entra-id-protection": "entra-id-protection",
    "detection/silver-fortianalyzer": "fortianalyzer",
    "detection/silver-portal": "portal",
    "detection/silver-report-phishing": "report-phishing",
    "detection/silver-sentinel": "sentinel",
}
"""ND13 reversed (NB-060): the ``flows/`` flow each moved notebook continues. On a database
that never had ``flows/`` (a demo reset since NB-060) the sync gives the notebook's new
``flows`` row this id, so a fresh database names its flows as an upgraded one does: their
canary definitions (``vibesoar_worker/canary/definitions.yaml``), history and links."""

HOMES: Final[dict[str, Capability]] = {
    source: contract.capability
    for contract in CAPABILITY_CONTRACTS.values()
    for source in contract.home_sources
}


def home_of(source_id: str | None) -> Capability | None:
    """The capability that fetches ``source_id`` (NB2); the portal's Silver is Detection's."""
    if source_id is None:
        return None
    if source_id == PORTAL:
        return PORTAL_HOME
    return HOMES.get(source_id)


@dataclass(frozen=True)
class Target:
    """A notebook a legacy row maps to."""

    capability: Capability
    stem: str
    kind: NotebookKind

    @property
    def notebook_id(self) -> str:
        return notebook_id(self.capability, self.stem)

    def mapping(self, version: int | None = None) -> LegacyMapping | None:
        """The contract's answer, or ``None`` when an id does not fit its pattern."""
        try:
            return LegacyMapping(
                notebook_id=self.notebook_id,
                capability=self.capability,
                kind=self.kind,
                version=version,
            )
        except ValidationError:
            return None


def _checked(target: Target) -> Target | None:
    return target if target.mapping() is not None else None


def flow_target(
    flow_id: str,
    *,
    stage: FlowStage,
    source_id: str | None,
    decision_point: DecisionPoint | None,
    capability_id: Capability | None = None,
    notebook_kind: NotebookKind | None = None,
    notebook_stem: str | None = None,
) -> Target | None:
    """The notebook that continues the flow ``flow_id`` (ND13), or ``None``."""
    if capability_id is not None and notebook_kind is not None and notebook_stem is not None:
        return _checked(Target(capability_id, notebook_stem, notebook_kind))
    if decision_point is not None:
        capability = DECISION_POINT_STAGES[decision_point][0]
        stem = "decide-" + decision_point.value.replace("_", "-")
        return _checked(Target(capability, stem, NotebookKind.DECIDE))
    home = home_of(source_id)
    if home is None:
        return None
    if stage is FlowStage.NORMALISE:
        return _checked(Target(home, f"silver-{source_id}", NotebookKind.SILVER))
    if stage is FlowStage.ENRICH:
        stem = ENRICH_STEMS.get(flow_id, f"enrich-{flow_id}")
        return _checked(Target(home, stem, NotebookKind.ENRICH))
    return None


def has_intake(compiled: CompiledDefinition) -> bool:
    """A definition that reads events or inventory gets an intake notebook (NB-011)."""
    if compiled.source is not None:
        return True
    plan = compiled.connector
    return plan is not None and (plan.events is not None or plan.inventory is not None)


def query_kinds(compiled: CompiledDefinition) -> int:
    return len(compiled.connector.queries) if compiled.connector is not None else 0


def intake_target(source_id: str, compiled: CompiledDefinition | None) -> Target | None:
    home = home_of(source_id)
    if home is None or source_id in CODE_CONNECTORS or source_id == PORTAL:
        return None
    if compiled is not None and not has_intake(compiled):
        return None
    return _checked(Target(home, f"bronze-{source_id}", NotebookKind.BRONZE_INTAKE))


def requests_target(source_id: str, compiled: CompiledDefinition | None) -> Target | None:
    home = home_of(source_id)
    if home is None or source_id in CODE_CONNECTORS or source_id == PORTAL:
        return None
    if compiled is None or query_kinds(compiled) == 0:
        return None
    stem = f"bronze-{source_id}{REQUESTS_SUFFIX}"
    return _checked(Target(home, stem, NotebookKind.BRONZE_REQUESTS))


def connector_target(source_id: str, compiled: CompiledDefinition) -> Target | None:
    """The notebook a connector's page redirects to: its intake, else its requests."""
    return intake_target(source_id, compiled) or requests_target(source_id, compiled)


def act_target(source_id: str, action_id: str) -> Target | None:
    home = home_of(source_id)
    if home is None or source_id in CODE_CONNECTORS or source_id == PORTAL:
        return None
    return _checked(Target(home, act_stem(source_id, action_id), NotebookKind.ACT))


__all__ = [
    "ENRICH_STEMS",
    "HOMES",
    "LEGACY_FLOW_IDS",
    "PORTAL",
    "Target",
    "act_target",
    "connector_target",
    "flow_target",
    "has_intake",
    "home_of",
    "intake_target",
    "query_kinds",
    "requests_target",
]
