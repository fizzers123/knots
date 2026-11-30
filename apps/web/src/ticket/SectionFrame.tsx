import type { ReactNode } from "react";

import { useT } from "../i18n";
import { isMasked } from "./masked";
import { CidPlaceholder, DateTime, label } from "./format";
import { records, str } from "./json";
import styles from "./TicketPage.module.css";
import type { ConnectorStatus, ContextSection } from "./types";

/**
 * Wraps one context section: source, freshness, and its state. A degraded section keeps
 * the data the other parts delivered and says which product is missing (NFR-12).
 */
const DOWN_STATES: ReadonlySet<string> = new Set(["down", "circuit_open", "degraded"]);

export function connectorName(
  connectors: readonly ConnectorStatus[] | undefined,
  id: string,
): string {
  return connectors?.find((c) => c.id === id)?.product ?? id;
}

/** Connector ids that feed a section: its `source` plus `data.sources[].connectorId`. */
export function sectionConnectorIds(section: ContextSection): string[] {
  const ids = new Set<string>();
  if (section.source !== null && section.source !== undefined) ids.add(section.source);
  for (const source of records(section.data?.sources)) {
    const id = str(source.connectorId);
    if (id !== undefined) ids.add(id);
  }
  return [...ids];
}

/** Connectors of the section that are down right now (from `listConnectors`). */
export function downConnectors(
  section: ContextSection,
  connectors: readonly ConnectorStatus[] | undefined,
): ConnectorStatus[] {
  const ids = new Set(sectionConnectorIds(section));
  return (connectors ?? []).filter((c) => ids.has(c.id) && DOWN_STATES.has(c.state));
}

export type EffectiveStatus = ContextSection["status"] | "masked";

/** The section's status, raised to `degraded` when one of its connectors is down. */
export function effectiveStatus(
  section: ContextSection,
  connectors: readonly ConnectorStatus[] | undefined,
): EffectiveStatus {
  if (isMasked(section, "message")) return "masked";
  if (section.status === "ok" && downConnectors(section, connectors).length > 0) return "degraded";
  return section.status;
}

export interface SectionFrameProps {
  section: ContextSection | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  /** Rendered while there is data to show (ok or degraded). */
  children: ReactNode;
}

export function SectionFrame({ section, connectors, children }: SectionFrameProps) {
  const t = useT();
  if (section === undefined) {
    return <p className={styles.muted}>{t("ticket.section.missing")}</p>;
  }
  const status = effectiveStatus(section, connectors);
  if (status === "masked") return <CidPlaceholder block />;

  const source =
    section.source === null || section.source === undefined
      ? undefined
      : connectorName(connectors, section.source);
  const down = downConnectors(section, connectors);
  const message = section.message ?? undefined;

  return (
    <div className={styles.sectionFrame} data-status={status}>
      <p className={styles.sectionMeta}>
        {source === undefined ? null : <span>{t("ticket.section.source", { source })}</span>}
        {section.fetchedAt === null || section.fetchedAt === undefined ? null : (
          <span>
            {t("ticket.section.fetchedAt")} <DateTime value={section.fetchedAt} />
          </span>
        )}
      </p>

      {status === "pending" ? (
        <p role="status" className={styles.notice}>
          {source === undefined
            ? t("ticket.section.pending")
            : t("ticket.section.pendingFrom", { source })}
        </p>
      ) : null}

      {status === "unavailable" ? (
        <p className={styles.notice}>
          {t("ticket.section.unavailable")}
          {message === undefined ? null : <> {message}</>}
        </p>
      ) : null}

      {status === "degraded" ? (
        <div className={styles.degraded} role="note" aria-labelledby={`degraded-${section.kind}`}>
          <p id={`degraded-${section.kind}`} className={styles.degradedTitle}>
            {t("ticket.section.degradedTitle")}
          </p>
          <p>
            {t("ticket.section.degradedBody", {
              source:
                down.length > 0
                  ? down.map((c) => c.product).join(", ")
                  : (source ?? t("ticket.section.unknownSource")),
            })}
          </p>
          {message === undefined ? null : <p className={styles.muted}>{message}</p>}
          {down.length > 0 ? (
            <ul className={styles.plainList}>
              {down.map((c) => (
                <li key={c.id}>
                  {c.product}: {label(t, "connectorState", c.state)}
                  {c.message === null || c.message === undefined ? null : <> ({c.message})</>}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {status === "ok" || status === "degraded" ? children : null}
    </div>
  );
}
