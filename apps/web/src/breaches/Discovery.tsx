import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import {
  DateTime,
  fromLocalInputValue,
  Heading,
  toLocalInputValue,
  UserRef,
} from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import type { Ticket } from "../ticket/types";
import { Button } from "../ui";
import {
  discoveryQueryOptions,
  useDecideCorrection,
  useRequestCorrection,
  type DiscoveryCorrection,
  type DiscoveryRequest,
} from "./api";
import { correctionProblem, MIN_REASON } from "./model";
import { PlainText, Refusal, StatusChip } from "./parts";
import styles from "./Breaches.module.css";

const REASON_MAX = 500;

/**
 * The awareness of a breach and its correction (AN-060, ADR 0028 PD1): when the controller
 * became aware (the anchor of every clock that counts from awareness), why, the corrections
 * applied and the requests. A correction is asked with a reason, to an earlier time only,
 * and applies once another member of the DPO team approves it (four-eyes, NFR-05); then the
 * clocks move. Reading it is a sensitive read of the API; free text is shown as text.
 */
export function DiscoverySection({
  ticket,
  mayRequest,
  mayDecide,
}: {
  ticket: Ticket;
  mayRequest: boolean;
  mayDecide: (excluded: readonly (string | null | undefined)[]) => boolean;
}) {
  const t = useT();
  const titleId = useId();
  const discovery = useQuery(discoveryQueryOptions(ticket.id));
  const data = discovery.data;
  const pending = data?.requests?.find((r) => r.status === "pending");

  return (
    <section className={styles.section} aria-labelledby={titleId} data-testid="breach-discovery">
      <Heading level={3} id={titleId}>
        {t("breaches.discovery.title")}
      </Heading>
      <p className={shared.muted}>{t("breaches.discovery.intro")}</p>
      {discovery.isPending ? (
        <p role="status" className={shared.muted}>
          {t("common.loading")}
        </p>
      ) : null}
      {discovery.isError ? <Refusal error={discovery.error} /> : null}
      {data !== undefined ? (
        <>
          <dl className={shared.facts}>
            <dt>{t("breaches.discovery.awareSince")}</dt>
            <dd data-testid="discovered-at">
              <DateTime iso={data.discoveredAt} />
            </dd>
            <dt>{t("breaches.discovery.rationale")}</dt>
            <dd>
              <PlainText
                value={data.discoveredRationale}
                masked={isMasked(data, "discoveredRationale")}
              />
            </dd>
          </dl>
          <Corrections
            corrections={data.corrections ?? []}
            masked={isMasked(data, "corrections.reason")}
            appliedAtMasked={isMasked(data, "corrections.appliedAt")}
          />
          {pending !== undefined ? (
            <PendingRequest
              ticketId={ticket.id}
              request={pending}
              masked={isMasked(data, "requests.reason")}
              mayDecide={mayDecide([pending.requestedBy])}
            />
          ) : null}
          <History requests={(data.requests ?? []).filter((r) => r.status !== "pending")} />
          {mayRequest && pending === undefined ? (
            <CorrectionForm ticketId={ticket.id} current={data.discoveredAt} />
          ) : null}
        </>
      ) : null}
    </section>
  );
}

function Corrections({
  corrections,
  masked,
  appliedAtMasked,
}: {
  corrections: readonly DiscoveryCorrection[];
  /** The API masked every correction's reason (`maskedFields`, AN-079). */
  masked: boolean;
  /** The API withheld when the corrections were applied, where the breach masks its dates
   * (`maskedFields`, AN-107). */
  appliedAtMasked: boolean;
}) {
  const t = useT();
  if (corrections.length === 0) return <p>{t("breaches.discovery.noCorrection")}</p>;
  return (
    <ul className={styles.records} aria-label={t("breaches.discovery.corrections")}>
      {corrections.map((c) => (
        <li key={`${c.previousAt}:${c.correctedAt}`} data-testid="discovery-correction">
          <p>
            {t("breaches.discovery.fromTo")} <DateTime iso={c.previousAt} /> →{" "}
            <DateTime iso={c.correctedAt} />
          </p>
          <p>
            <PlainText value={c.reason} masked={masked} />
          </p>
          <p className={shared.muted}>
            {t("breaches.discovery.requestedBy")} <UserRef userId={c.requestedBy} />
            {c.approvedBy == null ? null : (
              <>
                {" · "}
                {t("breaches.discovery.approvedBy")} <UserRef userId={c.approvedBy} />
              </>
            )}
            {" · "}
            {appliedAtMasked ? <CidPlaceholder /> : <DateTime iso={c.appliedAt} />}
          </p>
        </li>
      ))}
    </ul>
  );
}

function PendingRequest({
  ticketId,
  request,
  masked,
  mayDecide,
}: {
  ticketId: string;
  request: DiscoveryRequest;
  /** The API masked the requests' reasons (`maskedFields`, AN-079). */
  masked: boolean;
  mayDecide: boolean;
}) {
  const t = useT();
  const decide = useDecideCorrection(ticketId);
  const [note, setNote] = useState("");
  return (
    <div className={shared.form} data-testid="discovery-pending">
      <p>
        <StatusChip status="pending" /> {t("breaches.discovery.pending")}{" "}
        <DateTime iso={request.previousAt} /> → <DateTime iso={request.discoveredAt} />
      </p>
      <p>
        <PlainText value={request.reason} masked={masked} />
      </p>
      <p className={shared.muted}>
        {t("breaches.discovery.requestedBy")} <UserRef userId={request.requestedBy} />{" "}
        <DateTime iso={request.requestedAt} />
      </p>
      {mayDecide ? (
        <>
          <p className={shared.muted}>{t("breaches.discovery.decideHint")}</p>
          <label>
            <span className={shared.label}>{t("breaches.decision.note")}</span>
            <textarea
              className={shared.textarea}
              rows={2}
              maxLength={2000}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </label>
          <div className={shared.actions}>
            <Button
              variant="primary"
              disabled={decide.isPending}
              onClick={() => decide.mutate({ decision: "approve", sha256: request.sha256, note })}
            >
              {t("breaches.discovery.approve")}
            </Button>
            <Button
              disabled={decide.isPending}
              onClick={() => decide.mutate({ decision: "reject", sha256: request.sha256, note })}
            >
              {t("breaches.decision.reject")}
            </Button>
          </div>
        </>
      ) : (
        <p className={shared.muted}>{t("breaches.discovery.waiting")}</p>
      )}
      {decide.isError ? <Refusal error={decide.error} /> : null}
    </div>
  );
}

function History({ requests }: { requests: readonly DiscoveryRequest[] }) {
  const t = useT();
  const shown = requests.filter((r) => r.status !== "approved");
  if (shown.length === 0) return null;
  return (
    <ul className={styles.records} aria-label={t("breaches.discovery.history")}>
      {shown.map((r) => (
        <li key={r.id} data-testid="discovery-request">
          <StatusChip status={r.status} /> <DateTime iso={r.previousAt} /> →{" "}
          <DateTime iso={r.discoveredAt} /> · <UserRef userId={r.requestedBy} />
          {r.decidedBy == null ? null : (
            <>
              {" · "}
              <UserRef userId={r.decidedBy} />
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

function CorrectionForm({ ticketId, current }: { ticketId: string; current: string }) {
  const t = useT();
  const id = useId();
  const ask = useRequestCorrection(ticketId);
  const [at, setAt] = useState(() => toLocalInputValue(current));
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const corrected = fromLocalInputValue(at);
    const found = correctionProblem(current, corrected, reason);
    if (found !== null || corrected === undefined) {
      return setProblem(t(`breaches.discovery.problem.${found ?? "time"}`));
    }
    ask.mutate(
      { discoveredAt: corrected, reason: reason.trim() },
      { onSuccess: () => setReason("") },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.discovery.ask")}>
      <p className={shared.muted}>{t("breaches.discovery.askIntro")}</p>
      <label>
        <span className={shared.label}>{t("breaches.discovery.correctedAt")}</span>
        <input
          className={shared.input}
          type="datetime-local"
          value={at}
          onChange={(e) => setAt(e.target.value)}
        />
      </label>
      <div>
        <label>
          <span className={shared.label}>{t("breaches.discovery.reason")}</span>
          <input
            className={shared.input}
            value={reason}
            maxLength={REASON_MAX}
            aria-describedby={`${id}-reason-hint`}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <span id={`${id}-reason-hint`} className={shared.hint}>
          {t("breaches.discovery.reasonHint", { count: MIN_REASON })}
        </span>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {ask.isError ? <Refusal error={ask.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={ask.isPending}>
          {ask.isPending ? t("breaches.saving") : t("breaches.discovery.ask")}
        </Button>
      </div>
    </form>
  );
}
