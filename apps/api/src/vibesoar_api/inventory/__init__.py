"""Inventory (KN-012): services, service instances and the host context from the CMDB copy.

The worker syncs the ServiceNow-style CMDB (``vibesoar_worker.inventory``); this module
reads the synced copy. See ``README.md`` in this folder.
"""

from vibesoar_api.inventory.routes import (
    InventorySettings,
    get_inventory_settings,
    require_reader,
    router,
)

__all__ = ["InventorySettings", "get_inventory_settings", "require_reader", "router"]
