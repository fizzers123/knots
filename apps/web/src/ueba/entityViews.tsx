import type { EntityView } from "../entities";
import { UebaScoreView } from "./UebaScoreView";

/**
 * The UEBA score view of users in the entity drawer (SM-010), discovered by
 * src/entities/views.tsx (convention "entity views per kind", apps/web/README.md).
 */
export const entityViews: EntityView[] = [
  { kinds: ["user"], id: "ueba.score", component: UebaScoreView },
];
