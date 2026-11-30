"""Action and query kinds: the contract of every action and query, in code (ADR 0018, K2).

Today's 29 actions and 31 query kinds, moved out of the product mocks verbatim (CN-010),
plus the definition-only kinds: ``lakehouse.hunt`` and ``ueba.peer_baseline`` (LY-032),
``cti.objects`` and ``cti.publish_objects`` (AN-030, ADR 0030).
The kinds are an allowlist: a definition (content) can only implement a kind listed here,
at or above its risk floor, at or below its blast-radius ceiling and its timeout ceiling,
with one of its dry-run modes; ``tier0`` kinds (``pam.*``, ``pim.*``) only by a code
connector (CG10, CG19). See ``README.md`` in this folder.
"""

from collections.abc import Mapping

from vibesoar_connector_sdk.kinds import (
    citrix,
    cmdb,
    cti,
    directory,
    endpoint,
    entra,
    firewall,
    intel,
    lakehouse,
    mail,
    nac,
    pam,
    pim,
    sandbox,
    vuln,
)
from vibesoar_connector_sdk.kinds.base import (
    ALL_DRY_RUN_MODES,
    MAX_QUERY_ITEMS,
    MAX_TIMEOUT_SECONDS,
    QUERY_NAMESPACES,
    TIER0_NAMESPACES,
    ActionKind,
    KindRefusal,
    KindViolationError,
    QueryKind,
    QueryParams,
    ResultItem,
    SnakeResultItem,
    action_registry,
    query_registry,
    user_entity,
)

ACTION_KINDS: Mapping[str, ActionKind] = action_registry(
    (
        *endpoint.ACTIONS,
        *mail.ACTIONS,
        *firewall.ACTIONS,
        *nac.ACTIONS,
        *directory.ACTIONS,
        *entra.ACTIONS,
        *pim.ACTIONS,
        *pam.ACTIONS,
        *vuln.ACTIONS,
        *sandbox.ACTIONS,
        *citrix.ACTIONS,
        *cti.ACTIONS,
    )
)
"""Every action kind by id (``endpoint.isolate``), sorted."""

QUERY_KINDS: Mapping[str, QueryKind] = query_registry(
    (
        *endpoint.QUERIES,
        *mail.QUERIES,
        *firewall.QUERIES,
        *nac.QUERIES,
        *directory.QUERIES,
        *entra.QUERIES,
        *pim.QUERIES,
        *pam.QUERIES,
        *vuln.QUERIES,
        *sandbox.QUERIES,
        *citrix.QUERIES,
        *intel.QUERIES,
        *cmdb.QUERIES,
        *lakehouse.QUERIES,
        *cti.QUERIES,
    )
)
"""Every query kind by id (``endpoint.device_timeline``), sorted."""


def action_kind(action_id: str) -> ActionKind:
    """The kind of an action id. An unknown id is refused (K2: no custom kinds yet)."""
    try:
        return ACTION_KINDS[action_id]
    except KeyError:
        raise KindViolationError(action_id, KindRefusal.UNKNOWN_KIND) from None


def query_kind(namespace: str, name: str) -> QueryKind:
    """The query kind ``name`` (as a connector answers it) of an area."""
    kind_id = f"{namespace}.{name}"
    try:
        return QUERY_KINDS[kind_id]
    except KeyError:
        raise KindViolationError(kind_id, KindRefusal.UNKNOWN_KIND) from None


__all__ = [
    "ACTION_KINDS",
    "ALL_DRY_RUN_MODES",
    "MAX_QUERY_ITEMS",
    "MAX_TIMEOUT_SECONDS",
    "QUERY_KINDS",
    "QUERY_NAMESPACES",
    "TIER0_NAMESPACES",
    "ActionKind",
    "KindRefusal",
    "KindViolationError",
    "QueryKind",
    "QueryParams",
    "ResultItem",
    "SnakeResultItem",
    "action_kind",
    "query_kind",
    "user_entity",
]
