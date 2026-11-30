import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";

import { useLocale, useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { mono, visuallyHidden } from "../styles/classes";
import { Button } from "../ui";
import styles from "./Compliance.module.css";
import { formatDateTime, formatRemaining, remaining } from "./time";

/**
 * Small pieces shared by the compliance pages and the reporting card.
 *
 * "Decision support, not legal advice", shown wherever a reporting or control judgement appears.
 */
export function Disclaimer({ detail = false }: { detail?: boolean }) {
  const t = useT();
  return (
    <p className={styles.disclaimer} data-testid="disclaimer">
      <strong>{t("compliance.disclaimer")}</strong>
      {detail ? (
        <span className={styles.disclaimerDetail}>{t("compliance.disclaimer.detail")}</span>
      ) : null}
    </p>
  );
}

/** An API timestamp, formatted to the minute; `dateTime` keeps the exact API value. */
export function DateTime({ iso }: { iso: string }) {
  const locale = useLocale();
  return <time dateTime={iso}>{formatDateTime(iso, locale)}</time>;
}

/**
 * The state of a reporting clock, named as the kit's `SlaClock` names its states
 * (src/ui/sla.ts) so both read alike: `met`, `running`, `at_risk` (due within
 * `SOON_MINUTES`, with ▲) and `breached` (overdue).
 */
export type ReportingClockState = "met" | "running" | "at_risk" | "breached";

/** A reporting clock with less than this many minutes left is at risk (4 h, as before). */
export const SOON_MINUTES = 240;

/**
 * "Legal deadline" (`statutory`, the default the API leaves out of the JSON) or "Bank
 * target" (`target`): ADR 0028 PD5 labels the two differently wherever a clock appears.
 */
export function DeadlineKindLabel({ kind }: { kind?: string | null | undefined }) {
  const t = useT();
  const target = kind === "target";
  return (
    <span
      className={target ? styles.badgeNeutral : styles.badgeWarning}
      data-deadline-kind={target ? "target" : "statutory"}
    >
      {t(target ? "compliance.kind.target" : "compliance.kind.statutory")}
    </span>
  );
}

/**
 * "Met <time>" in the mono clock face. The time stays the API minute (`<time dateTime>`).
 */
export function MetAt({ iso }: { iso: string }) {
  const t = useT();
  return (
    <span className={`${mono} ${styles.clock}`} data-clock="met">
      {t("compliance.deadline.met")} <DateTime iso={iso} />
    </span>
  );
}

/**
 * A reporting clock: the kit's mono SLA clock look with the same states, but the words
 * and the minute precision of the reporting rules ("2 h 42 min left", "Overdue by 1 h 5
 * min"). At risk adds ▲ and, for screen readers, "due soon"; overdue says so in its words.
 */
export function Countdown({ dueAt, now }: { dueAt: string; now: number }) {
  const t = useT();
  const left = remaining(dueAt, now);
  const state: ReportingClockState = left.overdue
    ? "breached"
    : left.totalMinutes < SOON_MINUTES
      ? "at_risk"
      : "running";
  return (
    <span className={`${mono} ${styles.clock}`} data-clock={state}>
      {state === "at_risk" ? (
        <span className={styles.riskMark} aria-hidden="true">
          ▲{" "}
        </span>
      ) : null}
      <span data-testid="countdown">{formatRemaining(left, t)}</span>
      {state === "at_risk" ? (
        <span className={visuallyHidden}> {t("compliance.countdown.soon")}</span>
      ) : null}
    </span>
  );
}

export function Heading({
  level,
  id,
  children,
}: {
  level: number;
  id?: string;
  children: ReactNode;
}) {
  const clamped = Math.min(Math.max(level, 1), 6);
  const Tag = `h${String(clamped)}` as "h1" | "h2" | "h3" | "h4" | "h5" | "h6";
  return (
    <Tag id={id} className={styles[`h${String(Math.min(clamped, 4))}`]}>
      {children}
    </Tag>
  );
}

const TICKET_ID = /^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$/;
const ENTITY_ID = /^[a-z_]+:.+$/;

/** An evidence reference: tickets and entities become links, event ids stay text. */
export function EvidenceRef({ label, refId }: { label: string; refId: string }) {
  if (TICKET_ID.test(refId)) {
    return (
      <Link to={routePaths.ticket} params={{ ticketId: refId }}>
        {label}
      </Link>
    );
  }
  if (ENTITY_ID.test(refId)) {
    return (
      <Link to={routePaths.entity} params={{ entityId: refId }}>
        {label}
      </Link>
    );
  }
  return <span>{label}</span>;
}

export function LoadError({ onRetry }: { onRetry: () => void }) {
  const t = useT();
  return (
    <div role="alert" className={styles.error}>
      <p>{t("compliance.error")}</p>
      <Button size="small" onClick={onRetry}>
        {t("common.retry")}
      </Button>
    </div>
  );
}

export function Loading() {
  const t = useT();
  return (
    <p role="status" className={styles.muted}>
      {t("common.loading")}
    </p>
  );
}
