import { Link } from "@tanstack/react-router";
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { EntityLink } from "../entities";
import { useLocale, useT, type Translate } from "../i18n";
import { routePaths } from "../shell/paths";
import { mono } from "../styles/classes";
import { Button, Chip, type ChipTone } from "../ui";
import styles from "./shared.module.css";
import { ENTITY_ID_RE, TICKET_ID_RE } from "./sharedApi";

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

/**
 * Presentation pieces shared by the KN-026 views: headings, times, due and expiry clocks,
 * work item and evidence links, error and loading states. API text is rendered as text,
 * never as HTML (NFR-11).
 */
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

/** The current time, refreshed every `intervalMs` so clocks tick. */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

/**
 * "31 Mar 2027, 19:00 CEST": date, 24-hour time to the minute and the zone, in the
 * browser's zone. The exact API value stays in `<time dateTime>`.
 */
export function formatDateTime(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  }).format(date);
}

export function DateTime({ iso }: { iso: string | null | undefined }) {
  const locale = useLocale();
  const text = useMemo(
    () => (iso == null || iso === "" ? "" : formatDateTime(iso, locale)),
    [iso, locale],
  );
  if (iso == null || iso === "") return null;
  return <time dateTime={iso}>{text}</time>;
}

export interface Remaining {
  overdue: boolean;
  days: number;
  hours: number;
  minutes: number;
  totalMinutes: number;
}

/** Whole minutes between now and `dueAt`, cut off (never more time than is left). */
export function remaining(dueAt: string, now: number): Remaining {
  const diff = Date.parse(dueAt) - now;
  const totalMinutes = Math.floor(Math.abs(diff) / MINUTE);
  return {
    overdue: diff < 0,
    days: Math.floor(totalMinutes / 1440),
    hours: Math.floor((totalMinutes % 1440) / 60),
    minutes: totalMinutes % 60,
    totalMinutes,
  };
}

export function formatRemaining(left: Remaining, t: Translate): string {
  if (left.totalMinutes === 0) return t("findings.shared.clock.now");
  const time =
    left.days > 0
      ? t("findings.shared.duration.dh", { days: left.days, hours: left.hours })
      : left.hours > 0
        ? t("findings.shared.duration.hm", { hours: left.hours, minutes: left.minutes })
        : t("findings.shared.duration.m", { minutes: left.minutes });
  return t(left.overdue ? "findings.shared.clock.overdue" : "findings.shared.clock.left", {
    time,
  });
}

export interface DueClockProps {
  dueAt: string;
  now: number;
  /** Shown instead of the countdown once the clock has stopped (verified, expired, ...). */
  stoppedLabel?: string | undefined;
  /** Less time than this turns the clock to a warning. Default 14 days. */
  warnWithinDays?: number;
}

/**
 * A countdown to a due date or an expiry as the kit's chip: overdue in the danger tone,
 * soon in the warning tone. The words say the state, so colour is never the only cue.
 */
export function DueClock({ dueAt, now, stoppedLabel, warnWithinDays = 14 }: DueClockProps) {
  const t = useT();
  if (stoppedLabel !== undefined) {
    return (
      <span className={styles.clock} data-testid="due-clock">
        <Chip>{stoppedLabel}</Chip>
      </span>
    );
  }
  if (Number.isNaN(Date.parse(dueAt))) return null;
  const left = remaining(dueAt, now);
  const tone: ChipTone = left.overdue
    ? "danger"
    : Date.parse(dueAt) - now < warnWithinDays * DAY
      ? "warning"
      : "success";
  return (
    <span className={styles.clock} data-testid="due-clock">
      <Chip tone={tone}>{formatRemaining(left, t)}</Chip>
    </span>
  );
}

export function TicketRef({ ticketId }: { ticketId: string }) {
  return (
    <Link to={routePaths.ticket} params={{ ticketId }} className={mono}>
      {ticketId}
    </Link>
  );
}

/** A user id as a link to the user's entity (drawer). */
export function UserRef({ userId }: { userId: string }) {
  return <EntityLink entityId={`user:${userId}`}>{userId}</EntityLink>;
}

/** Evidence or a covered item: work items and entities are links, other ids stay text. */
export function RefLink({ refId, label }: { refId: string; label?: string }) {
  if (TICKET_ID_RE.test(refId)) {
    return (
      <Link to={routePaths.ticket} params={{ ticketId: refId }}>
        {label ?? refId}
      </Link>
    );
  }
  if (ENTITY_ID_RE.test(refId)) {
    return <EntityLink entityId={refId}>{label ?? refId}</EntityLink>;
  }
  return <span>{label ?? refId}</span>;
}

export function Loading() {
  const t = useT();
  return (
    <p role="status" className={styles.muted}>
      {t("common.loading")}
    </p>
  );
}

export function LoadError({ message, onRetry }: { message: string; onRetry: () => void }) {
  const t = useT();
  return (
    <div role="alert" className={styles.alert}>
      <p>{message}</p>
      <Button size="small" onClick={onRetry}>
        {t("common.retry")}
      </Button>
    </div>
  );
}

/** `<input type="datetime-local">` value for an ISO time, in the browser's zone. */
export function toLocalInputValue(iso: string | number): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

/** A datetime-local value (browser zone) as an ISO timestamp with zone, or undefined. */
export function fromLocalInputValue(value: string): string | undefined {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}
