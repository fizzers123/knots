"""Inventory (KN-012): sync the ServiceNow-style CMDB into services, instances and the graph.

Importing this package registers ``vibesoar.inventory.sync`` and the periodic sync. The
SLA functions live in ``vibesoar_policy.sla`` (re-exported here); enrichment links a
ticket's services through ``store.link_ticket_services``. See ``README.md`` in this
folder.
"""

from vibesoar_policy.sla import (
    VULNERABILITY_SLA_DAYS,
    strictest,
    vulnerability_due_at,
    vulnerability_sla_days,
)
from vibesoar_worker.inventory.models import CONNECTOR_ID, Snapshot, normalise
from vibesoar_worker.inventory.service import InventorySync, SyncReport
from vibesoar_worker.inventory.store import LinkOutcome, SyncChanges, link_ticket_services
from vibesoar_worker.inventory.tasks import (
    PERIODIC_TASK_NAME,
    QUEUE,
    TASK_NAME,
    defer_sync,
    sync_inventory,
    sync_inventory_periodic,
)

__all__ = [
    "CONNECTOR_ID",
    "PERIODIC_TASK_NAME",
    "QUEUE",
    "TASK_NAME",
    "VULNERABILITY_SLA_DAYS",
    "InventorySync",
    "LinkOutcome",
    "Snapshot",
    "SyncChanges",
    "SyncReport",
    "defer_sync",
    "link_ticket_services",
    "normalise",
    "strictest",
    "sync_inventory",
    "sync_inventory_periodic",
    "vulnerability_due_at",
    "vulnerability_sla_days",
]
