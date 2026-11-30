import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { DateTime, Heading, UserRef } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { meQueryOptions } from "../ticket/queries";
import type { Ticket } from "../ticket/types";
import { Button, Chip, InAppLink } from "../ui";
import {
  assessmentQueryOptions,
  useAssignBreach,
  useDecideSignOff,
  useRequestSignOff,
  useTransitionBreach,
  vocabulariesQueryOptions,
  type Assessment,
} from "./api";
import { AssessmentSection } from "./AssessmentForm";
import { ClocksSection } from "./Clocks";
import { DiscoverySection } from "./Discovery";
import { controllerOfTeam, mayDecideBreach, mayRequestCorrection, mayWorkBreach } from "./model";
import { breachRoutePaths } from "./paths";
import { PlainText, Refusal, StatusChip } from "./parts";
import styles from "./Breaches.module.css";
import { DraftsSection, NoticesSection } from "./Records";

/** The next steps of the workflow `breach` this page offers (PD1); the API guards each. */
const STEPS: Readonly<Record<string, readonly string[]>> = {
  new: ["assessing"],
  signed_off: ["notifying", "closed"],
  notifying: ["closed"],
};

/**
 * The breach page (AN-014, ADR 0028): a `data_breach` work item's own sections on the ticket
 * page. The DPO team works it here (the ticket header offers its workflow only to SOC roles):
 * take it, read and correct its awareness (four-eyes, AN-060), assess it, ask for and give
 * the sign-off, follow the clocks per regime, record the submissions, and write and approve
 * the authority drafts and the data-subject notices.
 * Every part loads on its own; a failure shows in that part only (NFR-12).
 */
export function BreachPanel({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const vocabularies = useQuery(vocabulariesQueryOptions);
  const assessment = useQuery(assessmentQueryOptions(ticket.id));
  const user = me.data?.user;
  const works = mayWorkBreach(user, ticket);
  const controllerId =
    assessment.data?.controllerId ??
    controllerOfTeam(vocabularies.data, ticket.assignmentGroupId)?.id;
  const controller = vocabularies.data?.controllers.find((c) => c.id === controllerId);
  const outage =
    (vocabularies.error instanceof ApiError && vocabularies.error.status === 503) ||
    (assessment.error instanceof ApiError && assessment.error.status === 503);

  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="breach-panel"
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("breaches.panel.title")}
        </Heading>
        <InAppLink href={breachRoutePaths.register}>{t("breaches.panel.register")}</InAppLink>
      </div>
      <p className={shared.notice}>{t("breaches.disclaimer")}</p>
      {vocabularies.data?.validated === false ? (
        <p className={shared.muted}>{t("breaches.notValidated")}</p>
      ) : null}
      <dl className={shared.facts}>
        <dt>{t("breaches.field.controller")}</dt>
        <dd>{controller?.name ?? controllerId ?? t("breaches.unknown")}</dd>
        <dt>{t("breaches.field.state")}</dt>
        <dd>
          <Chip tone="info">{t(`breaches.state.${ticket.state}`)}</Chip>
        </dd>
        <dt>{t("breaches.field.dpoTeam")}</dt>
        <dd>{ticket.assignmentGroupId ?? t("breaches.unknown")}</dd>
        <dt>{t("breaches.field.assignee")}</dt>
        <dd>
          {ticket.assigneeId == null ? (
            t("breaches.unassigned")
          ) : (
            <UserRef userId={ticket.assigneeId} />
          )}
        </dd>
      </dl>
      {outage ? (
        <p role="status" className={shared.notice}>
          {t("breaches.error.unavailable")}
        </p>
      ) : null}
      {works && user !== undefined ? (
        <WorkflowSteps ticket={ticket} userId={user.id} />
      ) : (
        <p className={shared.muted}>{t("breaches.readOnly")}</p>
      )}
      <DiscoverySection
        ticket={ticket}
        mayRequest={mayRequestCorrection(user, ticket)}
        mayDecide={(excluded) => mayDecideBreach(user, ticket, excluded)}
      />
      <AssessmentSection
        ticket={ticket}
        assessment={assessment}
        vocabularies={vocabularies.data}
        works={works}
      />
      <SignOffSection
        ticket={ticket}
        assessment={assessment.data ?? null}
        works={works}
        mayDecide={(excluded) => mayDecideBreach(user, ticket, excluded)}
      />
      <ClocksSection ticket={ticket} works={works} />
      <DraftsSection
        ticket={ticket}
        works={works}
        mayDecide={(excluded) => mayDecideBreach(user, ticket, excluded)}
      />
      <NoticesSection
        ticket={ticket}
        works={works}
        vocabularies={vocabularies.data}
        mayDecide={(excluded) => mayDecideBreach(user, ticket, excluded)}
      />
    </section>
  );
}

function WorkflowSteps({ ticket, userId }: { ticket: Ticket; userId: string }) {
  const t = useT();
  const transition = useTransitionBreach(ticket.id);
  const assign = useAssignBreach(ticket.id);
  const steps = STEPS[ticket.state] ?? [];
  const failed = transition.isError ? transition.error : assign.isError ? assign.error : null;
  if (steps.length === 0 && ticket.assigneeId != null) return null;
  return (
    <div className={styles.section}>
      <div className={shared.actions}>
        {ticket.assigneeId == null ? (
          <Button disabled={assign.isPending} onClick={() => assign.mutate(userId)}>
            {t("breaches.step.assignToMe")}
          </Button>
        ) : null}
        {steps.map((to) => (
          <Button
            key={to}
            variant={to === "closed" ? "default" : "primary"}
            disabled={transition.isPending}
            onClick={() => {
              assign.reset();
              transition.mutate(to);
            }}
          >
            {t(`breaches.step.${to}`)}
          </Button>
        ))}
      </div>
      {failed !== null ? <Refusal error={failed} /> : null}
    </div>
  );
}

function SignOffSection({
  ticket,
  assessment,
  works,
  mayDecide,
}: {
  ticket: Ticket;
  assessment: Assessment | null;
  works: boolean;
  mayDecide: (excluded: readonly (string | null | undefined)[]) => boolean;
}) {
  const t = useT();
  const titleId = useId();
  const ask = useRequestSignOff(ticket.id);
  const decide = useDecideSignOff(ticket.id);
  const [note, setNote] = useState("");
  const signOff = assessment?.signOff ?? null;
  const current =
    signOff !== null && assessment !== null && signOff.revision === assessment.revision;
  const pending = current && signOff.status === "pending";
  const thisRevisionNotYetAsked = !current;
  const canAsk =
    works && assessment !== null && ticket.state === "assessing" && thisRevisionNotYetAsked;
  const canDecide = pending && mayDecide([assessment.assessedBy, signOff.requestedBy]);

  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={3} id={titleId}>
        {t("breaches.signOff.title")}
      </Heading>
      <p className={shared.muted}>{t("breaches.signOff.intro")}</p>
      {signOff === null ? (
        <p>{t("breaches.signOff.none")}</p>
      ) : (
        <dl className={shared.facts} data-testid="sign-off">
          <dt>{t("breaches.signOff.status")}</dt>
          <dd>
            <StatusChip
              status={current || signOff.status !== "pending" ? signOff.status : "lapsed"}
            />
          </dd>
          <dt>{t("breaches.signOff.revision")}</dt>
          <dd>{t("breaches.revision", { revision: signOff.revision })}</dd>
          <dt>{t("breaches.signOff.requested")}</dt>
          <dd>
            <UserRef userId={signOff.requestedBy} /> <DateTime iso={signOff.requestedAt} />
          </dd>
          {signOff.decidedBy != null ? (
            <>
              <dt>{t("breaches.signOff.decided")}</dt>
              <dd>
                <UserRef userId={signOff.decidedBy} />{" "}
                {isMasked(assessment, "signOff.decidedAt") ? (
                  <CidPlaceholder />
                ) : (
                  <DateTime iso={signOff.decidedAt} />
                )}
              </dd>
            </>
          ) : null}
          {signOff.note != null && signOff.note !== "" ? (
            <>
              <dt>{t("breaches.signOff.note")}</dt>
              <dd>
                <PlainText value={signOff.note} masked={isMasked(assessment, "signOff.note")} />
              </dd>
            </>
          ) : null}
        </dl>
      )}
      {signOff !== null && !current ? (
        <p className={shared.muted}>{t("breaches.signOff.lapsedHint")}</p>
      ) : null}
      {pending && !canDecide ? (
        <p className={shared.muted}>{t("breaches.signOff.waiting")}</p>
      ) : null}
      {canAsk ? (
        <Button
          disabled={ask.isPending}
          onClick={() => ask.mutate({ revision: assessment.revision, sha256: assessment.sha256 })}
        >
          {t("breaches.signOff.ask")}
        </Button>
      ) : null}
      {ask.isError ? <Refusal error={ask.error} /> : null}
      {canDecide ? (
        <div className={shared.form}>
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
              onClick={() => decide.mutate({ decision: "approve", sha256: signOff.sha256, note })}
            >
              {t("breaches.signOff.approve")}
            </Button>
            <Button
              disabled={decide.isPending}
              onClick={() => decide.mutate({ decision: "reject", sha256: signOff.sha256, note })}
            >
              {t("breaches.decision.reject")}
            </Button>
          </div>
        </div>
      ) : null}
      {decide.isError ? <Refusal error={decide.error} /> : null}
    </section>
  );
}
