import { useT } from "../i18n";
import { Button } from "../ui";
import { useWatchTicket } from "./mutations";
import styles from "./TicketPage.module.css";
import type { Ticket } from "./types";

/** What the header offers: Watch, Stop watching, or nothing. */
export function watchOffer(
  ticket: Pick<Ticket, "watching" | "mayWatch">,
): "watch" | "unwatch" | null {
  if (ticket.watching === true) return "unwatch";
  return ticket.mayWatch === true ? "watch" : null;
}

/**
 * "Watch" and "Stop watching" in the ticket header (KN-011, AN-063). Watch shows only where
 * the API lets the caller watch (`Ticket.mayWatch`: `ticket.watch`, and a read that is not
 * only a breach's parent incident, which answers 403 `breach_parent_read_only`); stopping
 * needs no rule, so a watcher always sees it. The API decides every change.
 */
export function WatchButton({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const change = useWatchTicket(ticket.id);
  const offer = watchOffer(ticket);
  if (offer === null) return null;
  return (
    <>
      <Button
        size="small"
        disabled={change.isPending}
        aria-pressed={offer === "unwatch"}
        onClick={() => change.mutate(offer === "watch")}
      >
        {t(offer === "watch" ? "ticket.watch.start" : "ticket.watch.stop")}
      </Button>
      {change.isError ? (
        <p role="alert" className={styles.errorText}>
          {t("ticket.watch.failed")}
        </p>
      ) : null}
    </>
  );
}
