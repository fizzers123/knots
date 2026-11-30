import { useId, useState } from "react";

import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { bevelRaised } from "../styles/classes";
import { Button, Chip } from "../ui";
import {
  useDecideStartApproval,
  useRequestStartApproval,
  type InsiderCase,
  type StartApproval,
} from "./api";
import { DecisionForm } from "./DecisionForm";
import {
  isWhistleblowing,
  mayAskStart,
  mayDecideStart,
  startStage,
  type SessionUserLike,
} from "./model";
import { PlainText, Refusal, stageTone, useOutage } from "./parts";
import styles from "./Insider.module.css";

/**
 * Legal's approval before a whistleblowing case leaves Open (ADR 0029 IR2's trigger table,
 * AN-044): the owning team asks (no text: the report stays in the whistleblowing system), a
 * `legal_counsel` who is not the requester approves or rejects with a note. Each request
 * with its state, requester, decider and note; refusals by code through the catalog.
 */
export function StartApprovals({
  insiderCase: c,
  user,
}: {
  insiderCase: InsiderCase;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const titleId = useId();
  const ask = useRequestStartApproval(c.ticketId);
  const { report } = useOutage();
  const [done, setDone] = useState(false);
  if (!isWhistleblowing(c)) return null;
  const items = c.startApprovals ?? [];
  const stage = startStage(c);
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="insider-start-approvals"
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("insider.start.title")}
        </Heading>
        {mayAskStart(user, c) ? (
          <Button
            disabled={ask.isPending}
            onClick={() => {
              setDone(false);
              ask.mutate(undefined, { onSuccess: () => setDone(true), onError: report });
            }}
          >
            {ask.isPending ? t("insider.saving") : t("insider.start.request")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("insider.start.intro")}</p>
      <p role="status" className={stage === "approved" ? shared.success : shared.muted}>
        {stage === "approved"
          ? t("insider.start.approved")
          : stage === "requested"
            ? t("insider.start.waiting")
            : t("insider.start.none")}
      </p>
      {done ? (
        <p role="status" className={shared.success}>
          {t("insider.start.requested")}
        </p>
      ) : null}
      {ask.isError ? <Refusal error={ask.error} /> : null}
      {items.length > 0 ? (
        <ul className={styles.items} aria-label={t("insider.start.title")}>
          {items.map((item) => (
            <StartItem key={item.id} insiderCase={c} approval={item} user={user} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function StartItem({
  insiderCase: c,
  approval,
  user,
}: {
  insiderCase: InsiderCase;
  approval: StartApproval;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const name = useDisplayName();
  const decide = useDecideStartApproval(c.ticketId);
  const { report } = useOutage();
  return (
    <li className={styles.item} data-start-approval={approval.id}>
      <span className={styles.line}>
        <Chip tone={stageTone(approval.status)}>
          {t(`insider.request.status.${approval.status}`)}
        </Chip>
        <span>{t("insider.reveal.requestedBy", { userId: name(approval.requestedBy) })}</span>
        <DateTime iso={approval.requestedAt} />
      </span>
      {approval.decidedBy != null ? (
        <p className={shared.muted}>
          {t("insider.request.decidedBy", { userId: name(approval.decidedBy) })} ·{" "}
          <DateTime iso={approval.decidedAt} />
        </p>
      ) : null}
      {approval.note != null ? (
        <div>
          <span className={shared.label}>{t("insider.start.note")}</span>
          <PlainText value={approval.note} masked={approval.masked} block />
        </div>
      ) : null}
      {mayDecideStart(user, approval, c) ? (
        <DecisionForm
          label={t("insider.start.decide")}
          noteRequired
          pending={decide.isPending}
          error={decide.isError ? decide.error : undefined}
          done={decide.isSuccess}
          onDecide={(body) => decide.mutate({ id: approval.id, body }, { onError: report })}
        />
      ) : null}
    </li>
  );
}
