import { useParams } from "@tanstack/react-router";

import { readTrail } from "./drawerState";
import styles from "./EntityDrawer.module.css";
import { useLocationSearch } from "./EntityDrawerHost";
import { EntityPanel } from "./EntityPanel";

/**
 * /entities/$entityId: the drawer as a page inside the app frame. Global search links
 * here, and entity links lead here as long as no overlay host is mounted.
 */
export function EntityPage() {
  const params: Record<string, unknown> = useParams({ strict: false });
  const entityId = typeof params.entityId === "string" ? params.entityId : "";
  const trail = readTrail(useLocationSearch());
  return (
    <div className={styles.page}>
      <EntityPanel entityId={entityId} mode="page" trail={trail} headingLevel={1} />
    </div>
  );
}
