import { useEffect, useState } from "react";

import { useT } from "../i18n";
import { useDateTimeFormat } from "./labels";
import styles from "./QueuePage.module.css";
import type { Ticket } from "./queries";
import { summariseSla } from "./sla";

/** Current time, refreshed every `intervalMs`, so countdowns stay correct. */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

export function SlaBadge({ clocks, now }: { clocks: Ticket["sla"]; now: number }) {
  const t = useT();
  const format = useDateTimeFormat();
  const summary = summariseSla(clocks, now);
  const className = `${styles.badge} ${styles[`sla-${summary.status}`] ?? ""}`;

  switch (summary.status) {
    case "none":
      return <span className={className}>{t("queues.sla.none")}</span>;
    case "met":
      return <span className={className}>{t("queues.sla.met")}</span>;
    case "breached":
      return <span className={className}>{t("queues.sla.breached")}</span>;
    case "at_risk":
      return (
        <span className={className}>
          <time dateTime={summary.clock?.dueAt}>
            {t("queues.sla.atRisk", { count: summary.minutesLeft ?? 0 })}
          </time>
        </span>
      );
    case "on_track": {
      const dueAt = summary.clock?.dueAt ?? "";
      return (
        <span className={className}>
          <time dateTime={dueAt}>
            {t("queues.sla.onTrack", { due: format.format(new Date(dueAt)) })}
          </time>
        </span>
      );
    }
  }
}
