import type { EntityView } from "../entities";
import { InventoryEntityView } from "./ServiceEntityView";

/**
 * The service and service instance view in the entity drawer (KN-022), discovered by
 * src/entities/views.tsx (convention "entity views per kind", apps/web/README.md).
 */
export const entityViews: EntityView[] = [
  {
    kinds: ["service", "service_instance"],
    id: "inventory.service",
    component: InventoryEntityView,
  },
];
