import type { EntityView } from "../entities";
import { CtiEntityView } from "./CtiEntityView";

/**
 * The CTI attribute on ip, domain and file entities (AN-036), discovered by
 * src/entities/views.tsx (convention "entity views per kind", apps/web/README.md).
 */
export const entityViews: EntityView[] = [
  { kinds: ["ip", "domain", "file"], id: "cti.indicators", component: CtiEntityView },
];
