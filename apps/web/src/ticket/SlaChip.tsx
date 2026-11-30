import { useId, useState } from "react";

import { formatRemaining, remaining } from "../compliance";
import { useT, type Translate } from "../i18n";
import { Badge, DateTime, type Tone } from "./format";
import styles from "./TicketPage.module.css";
import type { SlaClock } from "./types";

/** Known clock names have a catalog label; others are shown readable ("first-response"). */
const KNOWN_CLOCKS: ReadonlySet<string> = new Set([
  "acknowledge",
  "analyst-review",
  "containment",
  "first-response",
  "resolution",
  "response",
  "approval",
  "implementation",
  "remediation",
  "triage",
]);

export function slaName(t: Translate, name: string): string {
  if (KNOWN_CLOCKS.has(name)) return t(`ticket.slaName.${name}`);
  const words = name.replace(/[-_]+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export type SlaStatus = "met" | "breached" | "overdue" | "running";

export function slaStatus(clock: SlaClock, now: number): SlaStatus {
  if (clock.metAt != null) return "met";
  if (clock.breached) return "breached";
  if (Date.parse(clock.dueAt) < now) return "overdue";
  return "running";
}

const TONE: Readonly<Record<SlaStatus, Tone>> = {
  met: "success",
  breached: "danger",
  overdue: "danger",
  running: "info",
};

/** The clock to show in the header: the earliest one not met, else none. */
export function nextClock(clocks: readonly SlaClock[]): SlaClock | undefined {
  return [...clocks]
    .filter((clock) => clock.metAt == null)
    .sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt))[0];
}

/**
 * The next SLA deadline as one chip, with every clock on demand. The next deadline is the
 * earliest clock that is not met yet; a breached or overdue clock comes first.
 */
export function SlaChip({ clocks, now }: { clocks: readonly SlaClock[]; now: number }) {
  const t = useT();
  const id = useId();
  const [open, setOpen] = useState(false);
  if (clocks.length === 0) return <>{t("ticket.sla.none")}</>;
  const next = nextClock(clocks);
  const status = next === undefined ? "met" : slaStatus(next, now);
  const text =
    next === undefined
      ? t("ticket.sla.allMet")
      : t(status === "breached" ? "ticket.sla.nextBreached" : "ticket.sla.next", {
          name: slaName(t, next.name),
          time: formatRemaining(remaining(next.dueAt, now), t),
        });
  return (
    <span className={styles.slaChip}>
      <Badge tone={TONE[status]}>{text}</Badge>
      {clocks.length > 1 ? (
        <button
          type="button"
          className={styles.linkButton}
          aria-expanded={open}
          aria-controls={`${id}-clocks`}
          onClick={() => setOpen((value) => !value)}
        >
          {t(open ? "ticket.sla.hideAll" : "ticket.sla.showAll", { count: clocks.length })}
        </button>
      ) : null}
      <ul id={`${id}-clocks`} className={styles.slaList} hidden={!open}>
        {clocks.map((clock) => {
          const clockStatus = slaStatus(clock, now);
          return (
            <li key={clock.name}>
              {slaName(t, clock.name)}{" "}
              <Badge tone={TONE[clockStatus]}>{t(`ticket.sla.${clockStatus}`)}</Badge>{" "}
              <span className={styles.muted}>
                {t("ticket.sla.due")} <DateTime value={clock.dueAt} />
              </span>
            </li>
          );
        })}
      </ul>
    </span>
  );
}
