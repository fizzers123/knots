import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { useT } from "../i18n";
import { entityKindLabel } from "../shell/GlobalSearch";
import { entityKeyOf } from "./drawerState";
import styles from "./EntityPanel.module.css";
import { Heading, subLevel, type HeadingLevel } from "./Heading";
import { EntityLink } from "./navigation";
import { neighbourhoodQueryOptions, type Edge, type Neighbourhood } from "./queries";
import { SectionError } from "./SectionError";

export interface RelatedEntity {
  id: string;
  displayName: string;
}

export interface RelatedGroup {
  /** `<edge kind>.out` when the root is the edge's source, `.in` when it is the target. */
  key: `${Edge["kind"]}.${"in" | "out"}`;
  entities: RelatedEntity[];
}

/** Groups the root's direct neighbours by edge kind and direction, in API order. */
export function relatedGroups(neighbourhood: Neighbourhood): RelatedGroup[] {
  const root = neighbourhood.root;
  const names = new Map(neighbourhood.entities.map((e) => [e.id, e.displayName]));
  const groups = new Map<RelatedGroup["key"], RelatedGroup>();
  const seen = new Set<string>();
  for (const edge of neighbourhood.edges) {
    const direction = edge.from === root ? "out" : edge.to === root ? "in" : undefined;
    if (direction === undefined) continue;
    const other = direction === "out" ? edge.to : edge.from;
    const key = `${edge.kind}.${direction}` as const;
    if (other === root || seen.has(`${key}|${other}`)) continue;
    seen.add(`${key}|${other}`);
    const group = groups.get(key) ?? { key, entities: [] };
    group.entities.push({ id: other, displayName: names.get(other) ?? entityKeyOf(other) });
    groups.set(key, group);
  }
  return [...groups.values()];
}

export function RelatedEntities({ entityId, level }: { entityId: string; level: HeadingLevel }) {
  const t = useT();
  const titleId = useId();
  const query = useQuery(neighbourhoodQueryOptions(entityId));
  const groups = query.data === undefined ? [] : relatedGroups(query.data);

  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={level} id={titleId} className={styles.sectionTitle}>
        {t("entities.related.title")}
      </Heading>
      {query.isPending && <p className={styles.muted}>{t("common.loading")}</p>}
      {query.isError && <SectionError onRetry={() => void query.refetch()} />}
      {query.data !== undefined && groups.length === 0 && (
        <p className={styles.muted}>{t("entities.related.empty")}</p>
      )}
      {groups.map((group) => (
        <RelatedGroupList key={group.key} group={group} level={subLevel(level)} />
      ))}
    </section>
  );
}

function RelatedGroupList({ group, level }: { group: RelatedGroup; level: HeadingLevel }) {
  const t = useT();
  const titleId = useId();
  return (
    <div className={styles.relatedGroup}>
      <Heading level={level} id={titleId} className={styles.subTitle}>
        {t(`entities.edge.${group.key}`)}{" "}
        <span className={styles.count}>
          {t("entities.related.count", { count: group.entities.length })}
        </span>
      </Heading>
      <ul className={styles.relatedList} aria-labelledby={titleId}>
        {group.entities.map((entity) => (
          <li key={entity.id} className={styles.relatedItem}>
            <span className={styles.kind}>{entityKindLabel(entity.id, t)}</span>
            <EntityLink entityId={entity.id}>{entity.displayName}</EntityLink>
          </li>
        ))}
      </ul>
    </div>
  );
}
