import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, type KeyboardEvent } from "react";

import { DateTime } from "../../findings/shared";
import { useT } from "../../i18n";
import { Button } from "../../ui";
import styles from "../TicketPage.module.css";
import { rawErrorKey, rawItemQueryOptions, type RawItem } from "./api";
import css from "./Lineage.module.css";
import { anyHidden, hasHidden, rawLines, visible } from "./raw";

const FOCUSABLE = "a[href], button:not(:disabled), [tabindex='0'], summary";

/** The payload's lines are keyed by index: they have no identity of their own, and their order never changes. */
function Payload({ item }: { item: RawItem }) {
  const t = useT();
  const masked = item.maskedFields ?? [];
  if (item.payload == null) {
    return <p className={styles.notice}>{t("ticket.lineage.raw.dropped")}</p>;
  }
  const lines = rawLines(item.payload, masked);
  return (
    <>
      {masked.length === 0 ? (
        <p className={styles.muted}>{t("ticket.lineage.raw.noMasked")}</p>
      ) : (
        <p className={styles.muted}>
          {t("ticket.lineage.raw.masked", { count: masked.length })}{" "}
          <span className={styles.mono}>{masked.map((path) => visible(path)).join(", ")}</span>
        </p>
      )}
      <pre
        className={css.raw}
        dir="ltr"
        tabIndex={0}
        aria-label={t("ticket.lineage.raw.payloadLabel")}
        data-raw-payload=""
      >
        {lines.map((line, index) => (
          <span
            key={index}
            className={`${css.line} ${css[`depth${String(Math.min(line.depth, 8))}`] ?? ""} ${line.masked ? css.masked : ""}`}
            data-masked={line.masked ? "true" : undefined}
          >
            {line.text}
            {line.masked ? (
              <span className={css.maskedMark}> {t("ticket.lineage.raw.maskedMark")}</span>
            ) : null}
          </span>
        ))}
      </pre>
    </>
  );
}

function Meta({ item }: { item: RawItem }) {
  const t = useT();
  const { meta } = item;
  const entityIds = item.entityIds ?? [];
  return (
    <dl className={css.meta}>
      <div>
        <dt>{t("ticket.lineage.raw.source")}</dt>
        <dd className={styles.mono}>
          {meta.sourceId}
          {meta.connectorVersion == null
            ? ""
            : ` · ${t("ticket.lineage.version", { version: meta.connectorVersion })}`}
          {meta.requestName == null ? "" : ` · ${meta.requestName}`}
        </dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.transportId")}</dt>
        <dd className={styles.mono}>{visible(item.transportId)}</dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.received")}</dt>
        <dd>
          <DateTime iso={meta.receivedAt} />
        </dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.occurred")}</dt>
        <dd>
          <DateTime iso={meta.occurredAt} />
        </dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.outcome")}</dt>
        <dd>
          {t(`ticket.lineage.outcome.${meta.outcome}`)}
          {meta.reason == null ? "" : ` (${meta.reason})`}
        </dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.classification")}</dt>
        <dd>{t(`layers.classification.${meta.classification}`)}</dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.state")}</dt>
        <dd>{t(`ticket.lineage.bronze.${meta.state}`)}</dd>
      </div>
      <div>
        <dt>{t("ticket.lineage.raw.hash")}</dt>
        <dd>
          <code className={styles.mono}>{meta.payloadSha256}</code>{" "}
          {item.hashVerified ? t("ticket.lineage.raw.hashVerified") : null}
        </dd>
      </div>
      {entityIds.length === 0 ? null : (
        <div>
          <dt>{t("ticket.lineage.raw.entities")}</dt>
          <dd className={styles.mono}>{entityIds.map((id) => visible(id)).join(", ")}</dd>
        </div>
      )}
    </dl>
  );
}

/**
 * The raw view (LY-021, ADR 0019 section 3.3, LAYERS L7): one linked Bronze item as the
 * connector produced it, masked by need-to-know, its hash checked by the API. Opened only
 * from a lineage row whose `rawViewable` the API set. The payload is preformatted text,
 * never rendered HTML; masked fields are marked; hidden characters are shown as escapes.
 * Every open is one audited read (`bronze.raw_viewed`); nothing is cached after it closes.
 * Keys inside the dialog never reach the page's shortcuts.
 */
export function RawItemDialog({ signalId, onClose }: { signalId: string; onClose: () => void }) {
  const t = useT();
  const id = useId();
  const ref = useRef<HTMLDivElement>(null);
  const raw = useQuery(rawItemQueryOptions(signalId));
  const titleId = `${id}-title`;
  const descriptionId = `${id}-description`;

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    ref.current?.querySelector<HTMLElement>("button")?.focus();
    return () => previous?.focus();
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    event.stopPropagation();
    if (event.key === "Escape") {
      onClose();
      return;
    }
    if (event.key !== "Tab" || ref.current === null) return;
    const focusable = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (first === undefined || last === undefined) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  const item = raw.data;
  const suspicious =
    item !== undefined &&
    (hasHidden(item.transportId) ||
      (item.entityIds ?? []).some(hasHidden) ||
      (item.maskedFields ?? []).some(hasHidden) ||
      anyHidden(item.payload));

  return (
    <div className={styles.backdrop}>
      <div
        ref={ref}
        className={`${styles.dialog} ${css.rawDialog}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        onKeyDown={onKeyDown}
      >
        <div className={css.dialogHeader}>
          <h2 id={titleId} className={styles.dialogTitle}>
            {t("ticket.lineage.raw.title")}
          </h2>
          <Button onClick={onClose}>{t("ticket.lineage.raw.close")}</Button>
        </div>
        <div id={descriptionId} className={styles.dialogBody}>
          <p>{t("ticket.lineage.raw.intro")}</p>
        </div>
        {raw.isPending ? (
          <p role="status" className={styles.muted}>
            {t("ticket.lineage.loading")}
          </p>
        ) : null}
        {raw.isError ? (
          <p role="alert" className={styles.errorText}>
            {t(rawErrorKey(raw.error))}
          </p>
        ) : null}
        {item === undefined ? null : (
          <>
            <Meta item={item} />
            {suspicious ? <p className={styles.muted}>{t("ticket.lineage.raw.escapes")}</p> : null}
            <Payload item={item} />
            <p className={styles.muted}>
              {t("ticket.lineage.raw.viewed")} <DateTime iso={item.viewedAt} />
            </p>
          </>
        )}
      </div>
    </div>
  );
}
