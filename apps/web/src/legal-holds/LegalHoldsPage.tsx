import { useQuery } from "@tanstack/react-query";
import type { LegalHoldStatus } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { Button, PageHeader } from "../ui";
import { holdsQueryOptions, useOrderHold } from "./api";
import { HeldTicketRef, HoldCard, Refusal } from "./HoldCard";
import { readsHolds, worksHolds } from "./model";
import styles from "./LegalHolds.module.css";

const OPEN: readonly LegalHoldStatus[] = ["active", "release_requested"];
const RELEASED: readonly LegalHoldStatus[] = ["released"];
const TICKET_RE = /^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$/;
// eslint-disable-next-line no-control-regex -- the class names the control characters a field must not hold
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

/**
 * /legal-holds (AN-025, ADR 0029 IR7): every legal hold for Legal and internal audit, by
 * status, each with its held work items, external holds and release; Legal orders a hold
 * here (Legal reads no work item itself, IR3, so it names the work items by id). Everyone
 * else reads "only Legal and internal audit see legal holds" (the API answers 403 anyway).
 */
export function LegalHoldsPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const user = me.data?.user;
  const [filter, setFilter] = useState<"open" | "released">("open");
  const [ordering, setOrdering] = useState(false);
  const [ordered, setOrdered] = useState<string | null>(null);
  const allowed = readsHolds(user);
  const holds = useQuery({
    ...holdsQueryOptions(filter === "open" ? OPEN : RELEASED),
    enabled: allowed,
  });

  if (me.isPending) {
    return (
      <p role="status" className={shared.muted}>
        {t("legal-holds.loading")}
      </p>
    );
  }
  if (!allowed) {
    return (
      <div className={shared.panel}>
        <PageHeader title={t("legal-holds.title")} />
        <p className={shared.muted}>{t("legal-holds.notForYou")}</p>
      </div>
    );
  }
  return (
    <div className={styles.list}>
      <PageHeader
        title={t("legal-holds.title")}
        description={
          <>
            {t("legal-holds.page.intro")}{" "}
            <span className={shared.muted}>{t("legal-holds.disclaimer")}</span>
          </>
        }
        actions={
          worksHolds(user) && !ordering ? (
            <Button
              variant="primary"
              onClick={() => {
                setOrdering(true);
                setOrdered(null);
              }}
            >
              {t("legal-holds.order.button")}
            </Button>
          ) : null
        }
      />
      {ordered !== null ? (
        <p role="status" className={shared.success}>
          {t("legal-holds.order.done")} {ordered}
        </p>
      ) : null}
      {ordering ? (
        <OrderForm
          onDone={(id) => {
            setOrdering(false);
            setOrdered(id);
          }}
          onCancel={() => setOrdering(false)}
        />
      ) : null}
      <label>
        <span className={shared.label}>{t("legal-holds.page.filter")}</span>
        <select
          className={shared.select}
          value={filter}
          onChange={(e) => setFilter(e.target.value === "released" ? "released" : "open")}
        >
          <option value="open">{t("legal-holds.page.filter.open")}</option>
          <option value="released">{t("legal-holds.page.filter.released")}</option>
        </select>
      </label>
      {holds.isError ? (
        <div role="alert" className={shared.alert}>
          <p>{t("legal-holds.loadError")}</p>
          <Button size="small" onClick={() => void holds.refetch()}>
            {t("common.retry")}
          </Button>
        </div>
      ) : holds.data === undefined ? (
        <p role="status" className={shared.muted}>
          {t("legal-holds.loading")}
        </p>
      ) : holds.data.items.length === 0 ? (
        <p className={shared.muted}>{t("legal-holds.none")}</p>
      ) : (
        <div className={styles.list}>
          {holds.data.items.map((hold) => (
            <HoldCard key={hold.id} hold={hold} user={user} />
          ))}
        </div>
      )}
    </div>
  );
}

function OrderForm({ onDone, onCancel }: { onDone: (id: string) => void; onCancel: () => void }) {
  const t = useT();
  const id = useId();
  const order = useOrderHold();
  const [reference, setReference] = useState("");
  const [reason, setReason] = useState("");
  const [tickets, setTickets] = useState("");
  const [children, setChildren] = useState(true);
  const [links, setLinks] = useState(true);
  const [problem, setProblem] = useState(false);
  const ids = tickets
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(false);
    const ref = reference.trim();
    const why = reason.trim();
    const valid =
      ref !== "" &&
      ref.length <= 200 &&
      !CONTROL_RE.test(ref) &&
      why.length >= 20 &&
      why.length <= 2000 &&
      !CONTROL_RE.test(why) &&
      ids.length >= 1 &&
      ids.length <= 50 &&
      new Set(ids).size === ids.length &&
      ids.every((x) => TICKET_RE.test(x));
    if (!valid) return setProblem(true);
    order.mutate(
      {
        legalReference: ref,
        reason: why,
        ticketIds: ids,
        includeChildren: children,
        includeLinks: links,
      },
      { onSuccess: (hold) => onDone(hold.id) },
    );
  };
  return (
    <section className={`${shared.workPanel} ${bevelRaised}`} aria-labelledby={`${id}-title`}>
      <Heading level={2} id={`${id}-title`}>
        {t("legal-holds.order.title")}
      </Heading>
      <form className={shared.form} onSubmit={submit} aria-label={t("legal-holds.order.title")}>
        <label>
          <span className={shared.label}>{t("legal-holds.order.reference")}</span>
          <input
            className={shared.input}
            value={reference}
            maxLength={200}
            onChange={(e) => setReference(e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("legal-holds.order.reason")}</span>
          <input
            className={shared.input}
            value={reason}
            maxLength={2000}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <div>
          <label>
            <span className={shared.label}>{t("legal-holds.order.tickets")}</span>
            <input
              className={shared.input}
              value={tickets}
              aria-describedby={`${id}-tickets`}
              onChange={(e) => setTickets(e.target.value)}
            />
          </label>
          <span id={`${id}-tickets`} className={shared.hint}>
            {t("legal-holds.order.ticketsHint")}
          </span>
          {ids.every((x) => TICKET_RE.test(x)) && ids.length > 0 ? (
            <p className={styles.line}>
              {ids.map((x) => (
                <HeldTicketRef key={x} ticketId={x} />
              ))}
            </p>
          ) : null}
        </div>
        <label className={shared.choice}>
          <input
            type="checkbox"
            checked={children}
            onChange={(e) => setChildren(e.target.checked)}
          />
          <span>{t("legal-holds.order.children")}</span>
        </label>
        <label className={shared.choice}>
          <input type="checkbox" checked={links} onChange={(e) => setLinks(e.target.checked)} />
          <span>{t("legal-holds.order.links")}</span>
        </label>
        {problem ? (
          <p role="alert" className={shared.fieldError}>
            {t("legal-holds.order.invalid")}
          </p>
        ) : null}
        {order.isError ? <Refusal error={order.error} /> : null}
        <div className={shared.actions}>
          <Button type="submit" variant="primary" disabled={order.isPending}>
            {order.isPending ? t("legal-holds.saving") : t("legal-holds.order.submit")}
          </Button>
          <Button onClick={onCancel}>{t("legal-holds.cancel")}</Button>
        </div>
      </form>
    </section>
  );
}
