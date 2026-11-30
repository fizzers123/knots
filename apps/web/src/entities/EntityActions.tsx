import { useQuery } from "@tanstack/react-query";
import { useId } from "react";

import { useT } from "../i18n";
import styles from "./EntityPanel.module.css";
import { Heading, type HeadingLevel } from "./Heading";
import { actionsQueryOptions, connectorsQueryOptions, type ActionDefinition } from "./queries";
import { SectionError } from "./SectionError";

const KIND_ALIASES: Readonly<Record<string, readonly string[]>> = {
  firewall_rule: ["rule"],
  ip: ["ipAddress"],
};

function camel(kind: string): string {
  return kind.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
}

/** Actions whose parameter schema has a `<kind>`, `<kind>Id` or `<kind>Ids` property. */
export function actionsForKind(
  actions: readonly ActionDefinition[],
  kind: string,
): ActionDefinition[] {
  const tokens = [camel(kind), ...(KIND_ALIASES[kind] ?? [])];
  const names = new Set(tokens.flatMap((token) => [token, `${token}Id`, `${token}Ids`]));
  return actions.filter((action) => {
    const properties = action.paramsSchema.properties;
    return (
      typeof properties === "object" &&
      properties !== null &&
      Object.keys(properties).some((name) => names.has(name))
    );
  });
}

/**
 * The catalog actions that take this kind of entity as a target. They are listed here
 * for orientation; running one happens on a ticket (VS-035), which is the justification
 * and the place the run is recorded.
 */
export function EntityActions({ kind, level }: { kind: string; level: HeadingLevel }) {
  const t = useT();
  const titleId = useId();
  const query = useQuery(actionsQueryOptions);
  const connectors = useQuery(connectorsQueryOptions);
  const actions = query.data === undefined ? [] : actionsForKind(query.data, kind);
  const product = (id: string) => connectors.data?.find((c) => c.id === id)?.product ?? id;

  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={level} id={titleId} className={styles.sectionTitle}>
        {t("entities.actions.title")}
      </Heading>
      {query.isPending && <p className={styles.muted}>{t("common.loading")}</p>}
      {query.isError && <SectionError onRetry={() => void query.refetch()} />}
      {query.data !== undefined && actions.length === 0 && (
        <p className={styles.muted}>{t("entities.actions.empty")}</p>
      )}
      {actions.length > 0 && (
        <>
          <ul className={styles.actions}>
            {actions.map((action) => (
              <li key={action.id} className={styles.action}>
                <span className={styles.actionTitle}>{action.title}</span>
                <span className={styles.risk} data-risk={action.riskClass}>
                  {t(`entities.actions.risk.${action.riskClass}`)}
                </span>
                <span className={styles.muted}>
                  {action.connectorId === null || action.connectorId === undefined
                    ? t(`capability.simple.${action.capability}`)
                    : product(action.connectorId)}
                </span>
                {action.supportsDryRun && (
                  <span className={styles.muted}>{t("entities.actions.dryRun")}</span>
                )}
              </li>
            ))}
          </ul>
          <p className={styles.hint}>{t("entities.actions.hint")}</p>
        </>
      )}
    </section>
  );
}
