import type { Translate } from "../i18n";
import type { HostContext, InventoryStatus } from "./queries";

/**
 * Pure helpers for the inventory views: what a host row shows and how old the last
 * CMDB sync is. The status rules mirror vibesoar_api.inventory (KN-012):
 *   ok          synced within the stale window; a host the CMDB does not list has no
 *               service instance ("Not in inventory")
 *   degraded    the last sync is too old (data shown with its age), or the host names a
 *               service instance that is not synced
 *   unavailable nothing has been synced yet (no inventory parts)
 *
 * A host row's state:
 *   known            instance, service and owner known
 *   not_in_inventory the CMDB does not list this host: a gap to fix, not an error
 *   instance_missing the host names a service instance the synced inventory does not have
 *   no_data          no inventory data at all (never synced, or still loading on the server)
 */
export type HostState = "known" | "not_in_inventory" | "instance_missing" | "no_data";

const NOT_IN_INVENTORY_PREFIX = "Not in inventory";

/**
 * What a host row shows. `ok` without an instance is always "not in inventory"; `degraded`
 * without one is either the same gap on a stale inventory or an instance that is not synced.
 */
export function hostState(host: HostContext): HostState {
  const instance = host.serviceInstance ?? undefined;
  const service = host.service ?? undefined;
  if (instance !== undefined && service !== undefined) return "known";
  if (host.status === "unavailable" || host.status === "pending") return "no_data";
  if (host.status === "ok") return "not_in_inventory";
  return (host.message ?? "").startsWith(NOT_IN_INVENTORY_PREFIX)
    ? "not_in_inventory"
    : "instance_missing";
}

/** Whether the panel must say its data is old or missing (NFR-12). */
export function isStale(status: InventoryStatus): boolean {
  return status === "degraded" || status === "unavailable";
}

function time(iso: string | null | undefined): number | undefined {
  if (iso === null || iso === undefined) return undefined;
  const value = Date.parse(iso);
  return Number.isNaN(value) ? undefined : value;
}

/**
 * The sync the panel's data comes from: the oldest `fetchedAt` of the degraded hosts
 * (the most honest age), else of all hosts. Undefined when no host carries one.
 */
export function lastSyncOf(hosts: readonly HostContext[]): string | undefined {
  const degraded = hosts.filter((host) => host.status === "degraded");
  const pool = degraded.length > 0 ? degraded : hosts;
  let oldest: { at: number; iso: string } | undefined;
  for (const host of pool) {
    const at = time(host.fetchedAt);
    if (at !== undefined && host.fetchedAt != null && (oldest === undefined || at < oldest.at)) {
      oldest = { at, iso: host.fetchedAt };
    }
  }
  return oldest?.iso;
}

const UNITS: readonly (readonly [Intl.RelativeTimeFormatUnit, number])[] = [
  ["day", 86_400_000],
  ["hour", 3_600_000],
  ["minute", 60_000],
];

/** "3 hours ago" in the reader's locale; under a minute is "now". */
export function syncAge(iso: string, now: number, locale: string, t: Translate): string {
  const at = time(iso);
  if (at === undefined) return t("inventory.sync.unknown");
  const elapsed = Math.max(0, now - at);
  const format = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  for (const [unit, size] of UNITS) {
    if (elapsed >= size) return format.format(-Math.floor(elapsed / size), unit);
  }
  return format.format(0, "minute");
}

/** `service:aa-1042` to `AA-1042`, `service_instance:at-1043` to `AT-1043`. */
export function inventoryIdOf(entityId: string): string | undefined {
  const match = /^(?:service|service_instance):((?:aa|at)-[0-9]{4})$/i.exec(entityId);
  return match?.[1]?.toUpperCase();
}

/** A string attribute of an entity, or undefined. */
export function stringAttribute(
  attributes: Readonly<Record<string, unknown>> | undefined,
  key: string,
): string | undefined {
  const value = attributes?.[key];
  return typeof value === "string" && value !== "" ? value : undefined;
}
