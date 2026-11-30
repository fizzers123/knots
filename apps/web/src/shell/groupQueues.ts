import { Capability } from "@vibesoar/contracts-ts";

import type { Queue } from "./queries";

export type CapabilityKey = Capability | "other";

export interface CapabilityGroup {
  capability: CapabilityKey;
  queues: Queue[];
}

export interface GroupedQueues {
  /** "Assigned to me" first, then "Waiting for my approval", then unknown personal kinds. */
  personal: Queue[];
  /** The queues of the caller's own teams (`groupIds` of `GET /me`), by name. */
  myTeams: Queue[];
  /** "Involving me", "Requested by me", "Watching" (KN-011), in that order. */
  involved: Queue[];
  /** Every other team queue by capability in contract order; empty capabilities are left out. */
  byCapability: CapabilityGroup[];
}

const CAPABILITY_ORDER: readonly CapabilityKey[] = [...Object.values(Capability), "other"];
const PERSONAL_ORDER: readonly string[] = ["assigned_to_me", "approvals"];
const INVOLVED_ORDER: readonly string[] = ["involved", "requested_by_me", "watching"];

const byName = (a: Queue, b: Queue): number => a.name.localeCompare(b.name);

/** Known kinds in their order; kinds the shell does not know yet go last, by name. */
function rank(order: readonly string[], queue: Queue): number {
  const index = order.indexOf(queue.kind);
  return index === -1 ? order.length : index;
}

export function groupQueues(
  queues: readonly Queue[],
  myGroupIds: readonly string[] = [],
): GroupedQueues {
  const mine = new Set(myGroupIds);
  const isMyTeam = (queue: Queue) => mine.has(queue.groupId ?? queue.id);

  const personal = queues
    .filter((queue) => queue.kind !== "group" && !INVOLVED_ORDER.includes(queue.kind))
    .sort((a, b) => rank(PERSONAL_ORDER, a) - rank(PERSONAL_ORDER, b) || byName(a, b));
  const involved = queues
    .filter((queue) => INVOLVED_ORDER.includes(queue.kind))
    .sort((a, b) => rank(INVOLVED_ORDER, a) - rank(INVOLVED_ORDER, b) || byName(a, b));
  const groups = queues.filter((queue) => queue.kind === "group");
  const myTeams = groups.filter(isMyTeam).sort(byName);

  const buckets = new Map<CapabilityKey, Queue[]>();
  for (const queue of groups) {
    if (isMyTeam(queue)) continue;
    const key: CapabilityKey = queue.capability ?? "other";
    buckets.set(key, [...(buckets.get(key) ?? []), queue]);
  }
  const byCapability = CAPABILITY_ORDER.flatMap((capability) => {
    const list = buckets.get(capability);
    return list === undefined ? [] : [{ capability, queues: [...list].sort(byName) }];
  });
  return { personal, myTeams, involved, byCapability };
}
