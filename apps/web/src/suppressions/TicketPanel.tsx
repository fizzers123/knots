import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { Window } from "../ui";
import { contextQueryOptions, signalsQueryOptions, suppressionsQueryOptions } from "./api";
import { StateChip, SuppressionLink, useMe, useWhen } from "./parts";
import { signalsPath, suppressionsPath } from "./paths";
import { maySuppress } from "./scope";
import { SuppressedBy } from "./SignalsPage";
import { SuppressSimilar } from "./SuppressSimilar";
import styles from "./Suppressions.module.css";

export interface PanelTicket {
  id: string;
  type: string;
}

/**
 * The suppression parts of a work item (FT-030, ADR 0025 S4):
 * - "Suppressions": the work item's signals, each with "Suppress similar" (this work item
 *   offered as the home), and the suppressions set from it with their state and expiry;
 * - on an incident, "Suppressed signals on these entities": per suppression and entity,
 *   how many signals were hidden in the last 30 days. A hidden signal may matter now.
 * Each part has its own queries; a failure degrades that part only (NFR-12).
 */
export function SuppressionsPanel({ ticket }: { ticket: PanelTicket }) {
  const t = useT();
  const { me } = useMe();
  const creates = maySuppress(me?.roles);
  return (
    <Window id="ticket.suppressions" title={t("suppressions.panel.title")} icon="alert">
      <div className={styles.stack}>
        {creates ? <TicketSignals ticket={ticket} /> : null}
        <OwnSuppressions ticketId={ticket.id} />
        <p className={styles.row}>
          <Link to={suppressionsPath}>{t("suppressions.panel.all")}</Link>
          {creates ? <Link to={signalsPath}>{t("suppressions.panel.allSignals")}</Link> : null}
        </p>
      </div>
    </Window>
  );
}

function TicketSignals({ ticket }: { ticket: PanelTicket }) {
  const t = useT();
  const signals = useQuery(signalsQueryOptions({ ticketId: ticket.id, limit: 20 }));
  const items = signals.data?.items ?? [];
  return (
    <section className={styles.stack} aria-label={t("suppressions.panel.signals")}>
      <h3 className={styles.subTitle}>{t("suppressions.panel.signals")}</h3>
      {signals.isPending ? <p role="status">{t("suppressions.loading")}</p> : null}
      {signals.isError ? (
        <p role="alert" className={styles.error}>
          {t("suppressions.loadError")}
        </p>
      ) : null}
      {signals.isSuccess && items.length === 0 ? (
        <p className={styles.muted}>{t("suppressions.panel.signalsNone")}</p>
      ) : null}
      {items.length === 0 ? null : (
        <ul className={styles.list}>
          {items.map((signal) => (
            <li key={signal.id} className={styles.item} data-signal-id={signal.id}>
              <p>
                <span className={styles.code}>{signal.sourceId}</span> ·{" "}
                {t(`suppressions.severity.${signal.severity}`)} · {signal.title}
              </p>
              {signal.suppressionId === null || signal.suppressionId === undefined ? null : (
                <p>
                  <SuppressedBy suppressionId={signal.suppressionId} />
                </p>
              )}
              <SuppressSimilar signal={signal} from={ticket} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function OwnSuppressions({ ticketId }: { ticketId: string }) {
  const t = useT();
  const when = useWhen();
  const list = useQuery(suppressionsQueryOptions({ ticketId, limit: 50 }));
  const items = list.data?.items ?? [];
  return (
    <section className={styles.stack} aria-label={t("suppressions.panel.own")}>
      <h3 className={styles.subTitle}>{t("suppressions.panel.own")}</h3>
      {list.isPending ? <p role="status">{t("suppressions.loading")}</p> : null}
      {list.isError ? (
        <p role="alert" className={styles.error}>
          {t("suppressions.loadError")}
        </p>
      ) : null}
      {list.isSuccess && items.length === 0 ? (
        <p className={styles.muted}>{t("suppressions.panel.ownNone")}</p>
      ) : null}
      {items.length === 0 ? null : (
        <ul className={styles.list}>
          {items.map((s) => (
            <li key={s.id} className={styles.item} data-suppression-id={s.id}>
              <SuppressionLink id={s.id} /> <StateChip state={s.state} />{" "}
              {t("suppressions.panel.scope", {
                source: s.scope.sourceId,
                width: t(`suppressions.width.${s.width}`),
                date: when(s.expiresAt),
              })}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/**
 * "N signals on <entity> were suppressed by SUP-n": nothing when there is nothing. A 404
 * is nothing too: the API answers it to a reader of a `cid` work item who sees it only
 * masked (NFR-07), so the section must not hint that something is there. Any other
 * failure says the section is unavailable (NFR-12).
 */
export function SuppressedContext({ ticketId }: { ticketId: string }) {
  const t = useT();
  const found = useQuery(contextQueryOptions(ticketId));
  if (found.isError && isNotFound(found.error)) return null;
  if (found.isError) {
    return (
      <p role="status" className={styles.muted}>
        {t("suppressions.context.unavailable")}
      </p>
    );
  }
  const items = found.data?.items ?? [];
  if (items.length === 0) return null;
  return (
    <Window
      id="ticket.suppressed-context"
      title={t("suppressions.context.title")}
      icon="alert"
      note={t("suppressions.context.intro")}
    >
      <ul className={styles.list} data-testid="suppressed-context">
        {items.map((item) => (
          <li key={`${item.suppressionId}-${item.entityId}`}>
            {t(
              item.count === 1
                ? "suppressions.context.line.one"
                : "suppressions.context.line.other",
              { count: item.count, entity: item.entityId, id: item.suppressionId },
            )}{" "}
            <SuppressionLink id={item.suppressionId} /> <StateChip state={item.state} />
          </li>
        ))}
      </ul>
    </Window>
  );
}

function isNotFound(error: unknown): boolean {
  return error instanceof ApiError && error.kind === "http" && error.status === 404;
}
