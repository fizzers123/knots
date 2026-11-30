import { useId, useState, type FormEvent, type ReactNode } from "react";

import { DateTime, fromLocalInputValue, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { bevelRaised, mono } from "../styles/classes";
import { Button, Chip } from "../ui";
import {
  useDecideCollection,
  useDecideExtension,
  useRequestCollection,
  useRequestExtension,
  type CollectionRequest,
  type ExtensionRequest,
  type InsiderCase,
} from "./api";
import { DecisionForm } from "./DecisionForm";
import {
  isClosed,
  isJustification,
  worksCase,
  mayDecideLegal,
  takesEvidence,
  type SessionUserLike,
} from "./model";
import { PlainText, Refusal, stageTone, useOutage } from "./parts";
import styles from "./Insider.module.css";

const SOURCE_RE = /^[a-z][a-z0-9_-]{1,63}$/;

interface Props {
  insiderCase: InsiderCase;
  user: SessionUserLike | undefined;
}

function Panel({
  title,
  intro,
  action,
  children,
  testId,
}: {
  title: string;
  intro: string;
  action: ReactNode;
  children: ReactNode;
  testId: string;
}) {
  const titleId = useId();
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid={testId}
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {title}
        </Heading>
        {action}
      </div>
      <p className={shared.muted}>{intro}</p>
      {children}
    </section>
  );
}

function StatusLine({
  request,
  children,
}: {
  request: CollectionRequest | ExtensionRequest;
  children?: ReactNode;
}) {
  const t = useT();
  const name = useDisplayName();
  return (
    <>
      <span className={styles.line}>
        <Chip tone={stageTone(request.status)}>
          {t(`insider.request.status.${request.status}`)}
        </Chip>
        <span>{t("insider.reveal.requestedBy", { userId: name(request.requestedBy) })}</span>
        <DateTime iso={request.requestedAt} />
        {children}
      </span>
      <PlainText value={request.reason} masked={request.masked} block />
      {request.decidedBy != null ? (
        <p className={shared.muted}>
          {t("insider.request.decidedBy", { userId: name(request.decidedBy) })} ·{" "}
          <DateTime iso={request.decidedAt} />
        </p>
      ) : null}
    </>
  );
}

/**
 * Collection requests (IRG6): the owning team asks, Legal decides, never the requester. A
 * collection is a review of what existing logs already hold over a past window, never
 * real-time monitoring. Each request of the case with its state and decider.
 */
export function CollectionRequests({ insiderCase: c, user }: Props) {
  const t = useT();
  const [asking, setAsking] = useState(false);
  const [done, setDone] = useState(false);
  const items = c.collections ?? [];
  const may = worksCase(user, c) && takesEvidence(c);
  return (
    <Panel
      testId="insider-collections"
      title={t("insider.collection.title")}
      intro={t("insider.collection.intro")}
      action={
        may && !asking ? (
          <Button
            onClick={() => {
              setAsking(true);
              setDone(false);
            }}
          >
            {t("insider.collection.request")}
          </Button>
        ) : null
      }
    >
      {done ? (
        <p role="status" className={shared.success}>
          {t("insider.collection.requested")}
        </p>
      ) : null}
      {asking ? (
        <CollectionForm
          insiderCase={c}
          onDone={() => {
            setAsking(false);
            setDone(true);
          }}
          onCancel={() => setAsking(false)}
        />
      ) : null}
      {items.length === 0 ? (
        <p className={shared.muted}>{t("insider.collection.none")}</p>
      ) : (
        <ul className={styles.items} aria-label={t("insider.collection.title")}>
          {items.map((item) => (
            <CollectionItem key={item.id} insiderCase={c} request={item} user={user} />
          ))}
        </ul>
      )}
    </Panel>
  );
}

function CollectionItem({
  insiderCase: c,
  request,
  user,
}: {
  insiderCase: InsiderCase;
  request: CollectionRequest;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const decide = useDecideCollection(c.ticketId);
  const { report } = useOutage();
  return (
    <li className={styles.item} data-collection={request.id}>
      <StatusLine request={request}>
        {request.sources.map((s) => (
          <span key={s} className={mono}>
            {s}
          </span>
        ))}
      </StatusLine>
      <p className={styles.line}>
        <DateTime iso={request.windowStart} />
        <span aria-hidden="true">–</span>
        <DateTime iso={request.windowEnd} />
      </p>
      {mayDecideLegal(user, request) && !isClosed(c) ? (
        <DecisionForm
          label={t("insider.request.decide")}
          pending={decide.isPending}
          error={decide.isError ? decide.error : undefined}
          done={decide.isSuccess}
          onDecide={(body) => decide.mutate({ id: request.id, body }, { onError: report })}
        />
      ) : null}
    </li>
  );
}

function CollectionForm({
  insiderCase: c,
  onDone,
  onCancel,
}: {
  insiderCase: InsiderCase;
  onDone: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const id = useId();
  const request = useRequestCollection(c.ticketId);
  const { report } = useOutage();
  const [sources, setSources] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const list = sources
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s !== "");
    if (
      list.length === 0 ||
      list.length > 10 ||
      new Set(list).size !== list.length ||
      !list.every((s) => SOURCE_RE.test(s))
    ) {
      return setProblem(t("insider.collection.sourcesInvalid"));
    }
    const start = fromLocalInputValue(from);
    const end = fromLocalInputValue(to);
    if (
      start === undefined ||
      end === undefined ||
      Date.parse(end) <= Date.parse(start) ||
      Date.parse(end) > Date.now()
    ) {
      return setProblem(t("insider.collection.windowInvalid"));
    }
    if (!isJustification(reason)) return setProblem(t("insider.workflow.justificationRequired"));
    request.mutate(
      { sources: list, windowStart: start, windowEnd: end, reason: reason.trim() },
      { onSuccess: onDone, onError: report },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.collection.request")}>
      <div>
        <label>
          <span className={shared.label}>{t("insider.collection.sources")}</span>
          <input
            className={shared.input}
            value={sources}
            aria-describedby={`${id}-sources`}
            onChange={(e) => setSources(e.target.value)}
          />
        </label>
        <span id={`${id}-sources`} className={shared.hint}>
          {t("insider.collection.sourcesHint")}
        </span>
      </div>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.collection.from")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("insider.collection.to")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={to}
            onChange={(e) => setTo(e.target.value)}
          />
        </label>
      </div>
      <label>
        <span className={shared.label}>{t("insider.reveal.reason")}</span>
        <input
          className={shared.input}
          value={reason}
          maxLength={2000}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {request.isError ? <Refusal error={request.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={request.isPending}>
          {request.isPending ? t("insider.saving") : t("insider.collection.submit")}
        </Button>
        <Button onClick={onCancel}>{t("insider.cancel")}</Button>
      </div>
    </form>
  );
}

/**
 * Extensions (IR6): the owning team asks, Legal decides, never the requester. An extension
 * moves the review date by at most the review period. Each request of the case with its
 * state and decider. An extension is how an overdue case takes evidence again, so it is
 * offered past the review date too.
 */
export function ExtensionRequests({ insiderCase: c, user }: Props) {
  const t = useT();
  const [asking, setAsking] = useState(false);
  const [done, setDone] = useState(false);
  const items = c.extensions ?? [];
  const may = worksCase(user, c) && !isClosed(c);
  return (
    <Panel
      testId="insider-extensions"
      title={t("insider.extension.title")}
      intro={t("insider.extension.intro")}
      action={
        may && !asking ? (
          <Button
            onClick={() => {
              setAsking(true);
              setDone(false);
            }}
          >
            {t("insider.extension.request")}
          </Button>
        ) : null
      }
    >
      {done ? (
        <p role="status" className={shared.success}>
          {t("insider.extension.requested")}
        </p>
      ) : null}
      {asking ? (
        <ExtensionForm
          insiderCase={c}
          onDone={() => {
            setAsking(false);
            setDone(true);
          }}
          onCancel={() => setAsking(false)}
        />
      ) : null}
      {items.length === 0 ? (
        <p className={shared.muted}>{t("insider.extension.none")}</p>
      ) : (
        <ul className={styles.items} aria-label={t("insider.extension.title")}>
          {items.map((item) => (
            <ExtensionItem key={item.id} insiderCase={c} request={item} user={user} />
          ))}
        </ul>
      )}
    </Panel>
  );
}

function ExtensionItem({
  insiderCase: c,
  request,
  user,
}: {
  insiderCase: InsiderCase;
  request: ExtensionRequest;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const decide = useDecideExtension(c.ticketId);
  const { report } = useOutage();
  return (
    <li className={styles.item} data-extension={request.id}>
      <StatusLine request={request}>
        <span>{t("insider.extension.byDays", { days: request.days })}</span>
      </StatusLine>
      {request.reviewAt != null ? (
        <p className={styles.line}>
          <span>{t("insider.field.review")}</span>
          <DateTime iso={request.reviewAt} />
        </p>
      ) : null}
      {mayDecideLegal(user, request) && !isClosed(c) ? (
        <DecisionForm
          label={t("insider.request.decide")}
          pending={decide.isPending}
          error={decide.isError ? decide.error : undefined}
          done={decide.isSuccess}
          onDecide={(body) => decide.mutate({ id: request.id, body }, { onError: report })}
        />
      ) : null}
    </li>
  );
}

function ExtensionForm({
  insiderCase: c,
  onDone,
  onCancel,
}: {
  insiderCase: InsiderCase;
  onDone: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const request = useRequestExtension(c.ticketId);
  const { report } = useOutage();
  const [days, setDays] = useState("30");
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const value = Number(days);
    if (!Number.isInteger(value) || value < 1 || value > 90) {
      return setProblem(t("insider.extension.daysInvalid"));
    }
    if (!isJustification(reason)) return setProblem(t("insider.workflow.justificationRequired"));
    request.mutate({ days: value, reason: reason.trim() }, { onSuccess: onDone, onError: report });
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.extension.request")}>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.extension.days")}</span>
          <input
            className={shared.input}
            type="number"
            min={1}
            max={90}
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </label>
      </div>
      <label>
        <span className={shared.label}>{t("insider.reveal.reason")}</span>
        <input
          className={shared.input}
          value={reason}
          maxLength={2000}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {request.isError ? <Refusal error={request.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={request.isPending}>
          {request.isPending ? t("insider.saving") : t("insider.extension.submit")}
        </Button>
        <Button onClick={onCancel}>{t("insider.cancel")}</Button>
      </div>
    </form>
  );
}
