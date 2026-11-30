import { useEffect, useMemo, useState, type ReactNode } from "react";

import { EntityLink as SharedEntityLink, WorkItemLink } from "../entities";
import { useLocale, useT, type Translate } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { Chip } from "../ui";
import styles from "./TicketPage.module.css";

/** Labels known to the catalog. A value outside the list is shown as it is (API data). */
const KNOWN: Readonly<Record<string, readonly string[]>> = {
  state: [
    "new",
    "in_progress",
    "contained",
    "eradication",
    "recovery",
    "resolved",
    "open",
    "waiting_for_approval",
    "approved",
    "rejected",
    "implemented",
    "closed",
    "triage",
    "converted",
    "assessing",
    "applicable",
    "not_applicable",
    "remediation",
    "risk_accepted",
    "verified",
    "requested",
    "active",
    "expired",
    "revoked",
    "signed_off",
    "notifying",
    "investigating",
    "referred",
  ],
  priority: ["low", "medium", "high", "critical"],
  type: [
    "incident",
    "threat_hunt",
    "problem",
    "firewall_change",
    "firewall_request",
    "access_request",
    "joiner",
    "mover",
    "leaver",
    "access_review",
    "rule_recertification",
    "vulnerability",
    "service_request",
    "security_report",
    "threat_advisory",
    "finding",
    "security_exception",
    "data_breach",
    "insider_case",
  ],
  classification: ["internal", "confidential", "cid"],
  sectionStatus: ["pending", "ok", "degraded", "unavailable"],
  connectorState: ["ok", "degraded", "down", "circuit_open"],
  riskClass: ["low", "medium", "high", "critical"],
};

export type LabelGroup = keyof typeof KNOWN;

/**
 * Shared presentation helpers: times, enum labels, CID placeholder, entity and ticket
 * links. API text is always rendered as text, never as HTML (NFR-11).
 *
 * `ticket.<group>.<value>` when the catalog has it, else the value itself.
 */
export function label(t: Translate, group: LabelGroup, value: string): string {
  return KNOWN[group]?.includes(value) === true ? t(`ticket.${group}.${value}`) : value;
}

/** The current time, refreshed every minute, for due and overdue marks. */
export function useNow(intervalMs = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

export function useDateTime(): (iso: string) => string {
  const locale = useLocale();
  const format = useMemo(
    () => new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }),
    [locale],
  );
  return (iso) => {
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? iso : format.format(date);
  };
}

/** A timestamp as `<time>`; unparsable input is shown as given. */
export function DateTime({ value }: { value: string | null | undefined }) {
  const format = useDateTime();
  if (value === null || value === undefined || value === "") return null;
  return <time dateTime={value}>{format(value)}</time>;
}

/** NFR-07: masked client data is shown as a labelled placeholder, never as the marker. */
export function CidPlaceholder({ block = false }: { block?: boolean }) {
  const t = useT();
  const Tag = block ? "p" : "span";
  return (
    <Tag className={block ? styles.cidBlock : styles.cid} data-cid-masked="true">
      <span>{t("ticket.cid.label")}</span>
      <span className={block ? undefined : visuallyHidden}>{t("ticket.cid.explanation")}</span>
    </Tag>
  );
}

/** Every entity mention opens the entity drawer (VS-033); without children it shows the name. */
export function EntityLink({ entityId, children }: { entityId: string; children?: ReactNode }) {
  return (
    <SharedEntityLink entityId={entityId} className={styles.entityLink ?? "entityLink"}>
      {children}
    </SharedEntityLink>
  );
}

/** A linked work item: opens in the side peek over the current page (RD-011). */
export function TicketLink({ ticketId }: { ticketId: string }) {
  return <WorkItemLink ticketId={ticketId} className={styles.mono} />;
}

export type Tone = "neutral" | "info" | "success" | "warning" | "danger";

/** A status chip: the kit's Chip (ADR 0020 U1), the words carry the meaning. */
export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <Chip tone={tone}>{children}</Chip>;
}

export function priorityTone(priority: string): Tone {
  switch (priority) {
    case "critical":
      return "danger";
    case "high":
      return "warning";
    case "medium":
      return "info";
    default:
      return "neutral";
  }
}

export function severityTone(severity: string | undefined): Tone {
  switch (severity?.toLowerCase()) {
    case "critical":
    case "high":
    case "malicious":
      return "danger";
    case "medium":
    case "suspicious":
      return "warning";
    case "low":
      return "info";
    default:
      return "neutral";
  }
}
