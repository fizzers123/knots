const USER_ID_RE = /^[a-z][a-z0-9_.-]{1,63}$/;

/**
 * The risk page of a user (FT-020): `/ueba/users/<login>`, registered in routes.tsx and
 * linked from the UEBA score view in the entity drawer.
 * Imported eagerly by the entity view registry (entityViews.tsx): no API imports here.
 */
export const uebaRoutePaths = {
  userRisk: "/ueba/users/$userId",
} as const;

/** The login of a `user:<login>` entity id, if it is one the API accepts. */
export function userIdOf(entityId: string): string | undefined {
  if (!entityId.startsWith("user:")) return undefined;
  const login = entityId.slice("user:".length);
  return USER_ID_RE.test(login) ? login : undefined;
}

/** The href of a user's risk page. */
export function userRiskHref(userId: string): string {
  return `/ueba/users/${encodeURIComponent(userId)}`;
}
