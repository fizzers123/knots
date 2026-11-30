import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useMemo } from "react";

import { useApprovalInboxCount } from "../actions";
import { frameworksQueryOptions } from "../compliance/queries";
import { buildMenu, readsQueues, showsApprovals } from "../home/menu";
import { hasBusinessRole } from "../home/policy";
import { groupSidebar, type SidebarModel } from "./groupSidebar";
import { queuesQueryOptions, type Queue } from "./queries";

export interface NavigationPerson {
  roles: readonly string[];
  groupIds?: readonly string[] | undefined;
}

export interface Navigation {
  model: SidebarModel;
  queues: UseQueryResult<Queue[]>;
}

/**
 * The person's navigation (RD-003): `buildMenu` (src/home/menu.ts, what the policy lets
 * them open) regrouped by `groupSidebar`. The sidebar renders its groups, the top bar's
 * New ▾ its `newMenu`, and the command palette (RD-010) lists the same pages. The only
 * calls are `GET /me`, `GET /queues`, the approvals inbox count and the framework list
 * (for "NIS2 measures"); each is shared with the pages through the query cache.
 *
 * The sidebar of `person`, with the queue list it was built from (for its states).
 */
export function useNavigation(person: NavigationPerson): Navigation {
  const { roles } = person;
  const groupIds = useMemo(() => person.groupIds ?? [], [person.groupIds]);
  const queues = useQuery({ ...queuesQueryOptions, enabled: readsQueues(roles) });
  /**
   * The "Approvals" count is the inbox's (what the caller may decide now), asked only of
   * those the entry is shown to; until it answers, the approvals queue's count stands in.
   */
  const approvalsCount = useApprovalInboxCount(showsApprovals(roles, queues.data));
  const frameworks = useQuery({ ...frameworksQueryOptions, enabled: hasBusinessRole(roles) });
  const model = useMemo(
    () =>
      groupSidebar(buildMenu({ roles, groupIds, queues: queues.data, approvalsCount }), {
        roles,
        groupIds,
        frameworks: frameworks.data,
      }),
    [roles, groupIds, queues.data, approvalsCount, frameworks.data],
  );
  return { model, queues };
}

/** New ▾ of `person`: the creatable types and the chooser. Asks the API for nothing. */
export function newMenuOf(person: NavigationPerson): SidebarModel["newMenu"] {
  const groupIds = person.groupIds ?? [];
  return groupSidebar(buildMenu({ roles: person.roles, groupIds, queues: undefined }), {
    roles: person.roles,
    groupIds,
  }).newMenu;
}
