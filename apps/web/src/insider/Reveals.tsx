import { useId, useState, type FormEvent } from "react";

import { DateTime, Heading, useNow } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { USER_ID_RE } from "../findings/sharedApi";
import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { bevelRaised } from "../styles/classes";
import { Button } from "../ui";
import {
  useDecideReveal,
  useRequestReveal,
  type InsiderCase,
  type RevealFileRead,
  type RevealRequest,
} from "./api";
import {
  isJustification,
  worksCase,
  mayDecideReveal,
  pendingStepRole,
  revealStage,
  type SessionUserLike,
} from "./model";
import { PlainText, Refusal, StageChip, useOutage } from "./parts";
import styles from "./Insider.module.css";
import { DecisionForm } from "./DecisionForm";

/**
 * The reveal (ADR 0029 IR5): the owning team requests it (reason, readers, duration); HR
 * then Legal decide, two different people, neither the requester, a named reader nor the
 * opener, without the identity. Every request of the case with its stage: requested, HR
 * approved (waits for Legal), revealed until …, rejected, ended. One rejection ends it.
 */
export function Reveals({
  insiderCase: c,
  user,
}: {
  insiderCase: InsiderCase;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const titleId = useId();
  const [asking, setAsking] = useState(false);
  const [done, setDone] = useState(false);
  const team = worksCase(user, c);
  const reveals = c.reveals ?? [];
  const mayRequest = team && c.state !== "closed";
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="insider-reveals"
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("insider.reveal.title")}
        </Heading>
        {mayRequest && !asking ? (
          <Button
            onClick={() => {
              setAsking(true);
              setDone(false);
            }}
          >
            {t("insider.reveal.request")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("insider.reveal.intro")}</p>
      {done ? (
        <p role="status" className={shared.success}>
          {t("insider.reveal.requested")}
        </p>
      ) : null}
      {asking && user !== undefined ? (
        <RevealForm
          insiderCase={c}
          requester={user.id}
          onDone={() => {
            setAsking(false);
            setDone(true);
          }}
          onCancel={() => setAsking(false)}
        />
      ) : null}
      {reveals.length === 0 ? (
        <p className={shared.muted}>{t("insider.reveal.none")}</p>
      ) : (
        <ul className={styles.items} aria-label={t("insider.reveal.title")}>
          {reveals.map((reveal) => (
            <RevealItem key={reveal.id} insiderCase={c} reveal={reveal} user={user} />
          ))}
        </ul>
      )}
    </section>
  );
}

function RevealItem({
  insiderCase: c,
  reveal,
  user,
}: {
  insiderCase: InsiderCase;
  reveal: RevealRequest;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const now = useNow();
  const name = useDisplayName();
  const decide = useDecideReveal(c.ticketId);
  const { report } = useOutage();
  const stage = revealStage(reveal, now);
  const waiting = pendingStepRole(reveal);
  const [hr, legal] = reveal.approvedBy ?? [];
  const may = mayDecideReveal(user, reveal, c.openedBy) && c.state !== "closed";
  return (
    <li className={styles.item} data-reveal={reveal.id} data-stage={stage}>
      <span className={styles.line}>
        <StageChip stage={stage} />
        <span>{t("insider.reveal.requestedBy", { userId: name(reveal.requestedBy) })}</span>
        <DateTime iso={reveal.requestedAt} />
        <span>{t("insider.reveal.days", { days: reveal.durationDays })}</span>
      </span>
      <PlainText value={reveal.reason} masked={reveal.masked} block />
      <p className={shared.muted}>
        {reveal.readers.length === 0
          ? t("insider.reveal.onlyRequester")
          : t("insider.reveal.readersList", { readers: reveal.readers.map(name).join(", ") })}
      </p>
      {hr !== undefined ? <p>{t("insider.reveal.hrApprovedBy", { userId: name(hr) })}</p> : null}
      {legal !== undefined ? (
        <p>{t("insider.reveal.legalApprovedBy", { userId: name(legal) })}</p>
      ) : null}
      {reveal.expiresAt != null ? (
        <p className={styles.line}>
          <span>{t("insider.reveal.until")}</span>
          <DateTime iso={reveal.expiresAt} />
        </p>
      ) : null}
      {reveal.approvedAt != null ? <FileReads reveal={reveal} /> : null}
      {waiting !== undefined ? (
        <p className={shared.muted}>{t(`insider.reveal.waitsFor.${waiting}`)}</p>
      ) : null}
      {may ? (
        <DecisionForm
          label={t(
            waiting === "legal_counsel" ? "insider.reveal.decideLegal" : "insider.reveal.decideHr",
          )}
          pending={decide.isPending}
          error={decide.isError ? decide.error : undefined}
          done={decide.isSuccess}
          onDecide={(body) => decide.mutate({ id: reveal.id, body }, { onError: report })}
        />
      ) : null}
    </li>
  );
}

const MAX_READERS = 4;

function RevealForm({
  insiderCase: c,
  requester,
  onDone,
  onCancel,
}: {
  insiderCase: InsiderCase;
  requester: string;
  onDone: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const id = useId();
  const request = useRequestReveal(c.ticketId);
  const { report } = useOutage();
  const [reason, setReason] = useState("");
  const [readers, setReaders] = useState("");
  const [days, setDays] = useState("14");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (!isJustification(reason)) return setProblem(t("insider.workflow.justificationRequired"));
    const named = readers
      .split(",")
      .map((r) => r.trim())
      .filter((r) => r !== "");
    if (
      named.length > MAX_READERS ||
      new Set(named).size !== named.length ||
      named.includes(requester) ||
      !named.every((r) => USER_ID_RE.test(r))
    ) {
      return setProblem(t("insider.reveal.readersInvalid"));
    }
    const duration = Number(days);
    if (!Number.isInteger(duration) || duration < 1 || duration > 30) {
      return setProblem(t("insider.reveal.durationInvalid"));
    }
    request.mutate(
      { reason: reason.trim(), readers: named, durationDays: duration },
      { onSuccess: onDone, onError: report },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.reveal.request")}>
      <label>
        <span className={shared.label}>{t("insider.reveal.reason")}</span>
        <input
          className={shared.input}
          value={reason}
          maxLength={2000}
          aria-describedby={`${id}-reason`}
          onChange={(e) => setReason(e.target.value)}
        />
      </label>
      <span id={`${id}-reason`} className={shared.hint}>
        {t("insider.reveal.reasonHint")}
      </span>
      <div className={shared.grid}>
        <div>
          <label>
            <span className={shared.label}>{t("insider.reveal.readers")}</span>
            <input
              className={shared.input}
              value={readers}
              aria-describedby={`${id}-readers`}
              onChange={(e) => setReaders(e.target.value)}
            />
          </label>
          <span id={`${id}-readers`} className={shared.hint}>
            {t("insider.reveal.readersHint")}
          </span>
        </div>
        <div>
          <label>
            <span className={shared.label}>{t("insider.reveal.duration")}</span>
            <input
              className={shared.input}
              type="number"
              min={1}
              max={30}
              value={days}
              aria-describedby={`${id}-days`}
              onChange={(e) => setDays(e.target.value)}
            />
          </label>
          <span id={`${id}-days`} className={shared.hint}>
            {t("insider.reveal.durationHint")}
          </span>
        </div>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {request.isError ? <Refusal error={request.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={request.isPending}>
          {request.isPending ? t("insider.saving") : t("insider.reveal.submit")}
        </Button>
        <Button onClick={onCancel}>{t("insider.cancel")}</Button>
      </div>
    </form>
  );
}

/**
 * The reveal's use (AN-061): every case file downloaded under it, who and when, by the
 * pseudonymised file name. HR, Legal, the auditor and the team read it on the case.
 */
function FileReads({ reveal }: { reveal: RevealRequest }) {
  const t = useT();
  const name = useDisplayName();
  const reads: RevealFileRead[] = reveal.fileReads ?? [];
  if (reads.length === 0) {
    return <p className={shared.muted}>{t("insider.reveal.noFileReads")}</p>;
  }
  return (
    <div data-testid="insider-reveal-file-reads">
      <p>{t("insider.reveal.fileReads")}</p>
      <ul className={styles.items} aria-label={t("insider.reveal.fileReads")}>
        {reads.map((read) => (
          <li key={`${read.attachmentId}-${read.readAt}-${read.readBy}`} className={styles.line}>
            <span>
              {t("insider.reveal.fileRead", { userId: name(read.readBy), fileName: read.fileName })}
            </span>
            <DateTime iso={read.readAt} />
          </li>
        ))}
      </ul>
    </div>
  );
}
