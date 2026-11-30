import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useMemo } from "react";

import { readsQueues, showsApprovals } from "../home/menu";
import { groupQueues } from "./groupQueues";
import { routePaths } from "./paths";
import { sessionQueryOptions } from "./people";
import { queuesQueryOptions } from "./queries";
import { useShortcuts, type Shortcut } from "./shortcuts";

const SEARCH: Shortcut = {
  id: "search",
  keys: ["/"],
  labelKey: "shell.shortcuts.search",
  group: "global",
};

/**
 * The app-wide shortcuts (UX WP3): `g a` Assigned to me, `g q` the caller's own team queue,
 * `g p` Approvals, `/` search (handled by GlobalSearch). Each one is registered only when the
 * caller has that destination, using the same rules as the menu (deny by default).
 */
export function GlobalShortcuts() {
  const navigate = useNavigate();
  const me = useQuery(sessionQueryOptions);
  const roles = me.data?.user.roles;
  const groupIds = me.data?.user.groupIds;
  const queues = useQuery({
    ...queuesQueryOptions,
    enabled: roles !== undefined && readsQueues(roles),
  });

  const shortcuts = useMemo(() => {
    const list: Shortcut[] = [SEARCH];
    if (roles === undefined) return list;
    const goQueue = (queueId: string) => () =>
      void navigate({ to: routePaths.queue, params: { queueId } });
    const mine = queues.data?.find((queue) => queue.kind === "assigned_to_me");
    if (mine !== undefined) {
      list.push({
        id: "go-assigned",
        keys: ["g", "a"],
        labelKey: "shell.shortcuts.goAssigned",
        group: "global",
        run: goQueue(mine.id),
      });
    }
    const team = groupQueues(queues.data ?? [], groupIds ?? []).myTeams[0];
    if (team !== undefined) {
      list.push({
        id: "go-team",
        keys: ["g", "q"],
        labelKey: "shell.shortcuts.goTeam",
        group: "global",
        run: goQueue(team.id),
      });
    }
    if (showsApprovals(roles, queues.data)) {
      list.push({
        id: "go-approvals",
        keys: ["g", "p"],
        labelKey: "shell.shortcuts.goApprovals",
        group: "global",
        run: () => void navigate({ to: routePaths.approvals }),
      });
    }
    return list;
  }, [navigate, roles, groupIds, queues.data]);

  useShortcuts(shortcuts);
  return null;
}
