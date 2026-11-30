import { useQuery } from "@tanstack/react-query";

import { meQueryOptions, teamMembersQueryOptions } from "./queries";
import type { Ticket } from "./types";

export interface People {
  /** The display name of a login, or the login itself when unknown. */
  name: (login: string) => string;
  /** The caller's login, once `getMe` answered. */
  me: string | undefined;
}

/**
 * Display names for the people on a work item. The ticket carries logins only; names come
 * from the caller's own session and the team's member list (`listUsers?groupId=`). A login
 * nobody resolved is shown as it is.
 */
export function usePeople(ticket: Pick<Ticket, "assignmentGroupId">): People {
  const me = useQuery(meQueryOptions);
  const groupId = ticket.assignmentGroupId ?? "";
  const team = useQuery({ ...teamMembersQueryOptions(groupId), enabled: groupId !== "" });
  const names = new Map<string, string>();
  for (const person of team.data?.items ?? []) names.set(person.id, person.displayName);
  const user = me.data?.user;
  if (user !== undefined) names.set(user.id, user.displayName);
  return { name: (login) => names.get(login) ?? login, me: user?.id };
}
