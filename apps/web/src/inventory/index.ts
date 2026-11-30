/** Public API of the inventory feature (KN-022). Other features import only from here. */
export { AffectedHostsPanel } from "./AffectedHostsPanel";
export type { AffectedHostsPanelProps } from "./AffectedHostsPanel";
export { CriticalityBadge, EnvironmentBadge } from "./badges";
export { InventoryEntityView } from "./ServiceEntityView";
export type { InventoryEntityViewProps } from "./ServiceEntityView";
export { ticketServicesQueryOptions, serviceQueryOptions } from "./queries";
