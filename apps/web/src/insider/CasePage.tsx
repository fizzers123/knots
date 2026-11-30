import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId } from "react";

import { MarkdownHtml } from "../activity";
import { DateTime, DueClock, Heading, useNow } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { CaseHolds } from "../legal-holds";
import { bevelRaised, mono } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { Button, Chip, PageHeader, Warning } from "../ui";
import { Activity } from "./Activity";
import { caseQueryOptions, errorStatus, stubQueryOptions, type InsiderCase } from "./api";
import { Evidence } from "./Evidence";
import { isOwningTeam, worksCase } from "./model";
import { Classification } from "./Classification";
import { CaseRef, MaskedText, OutageNotice, OutageProvider, PlainText } from "./parts";
import { isInsiderCaseId } from "./paths";
import { CollectionRequests, ExtensionRequests } from "./Requests";
import { RevealBanner } from "./RevealBanner";
import { Reveals } from "./Reveals";
import { StartApprovals } from "./StartApprovals";
import { TriggerRef } from "./TriggerRef";
import { Workflow } from "./Workflow";
import styles from "./Insider.module.css";

/**
 * The insider case page (/insider-cases/$ticketId, AN-025, ADR 0029). The case loads only
 * through `getInsiderCase` and the other `insider_cases` routes, never `getTicket`,
 * `listActivity` or the attachment routes (they answer 404 for a case, AN-022). A reader of
 * the case sees it pseudonymised (IR3, IR4); a SOC reader outside the owning team sees the
 * stub (`getInsiderCaseStub`); everyone else "no case to show you". Every part below the
 * header loads on its own, and a configuration outage stops the actions, never the reads.
 */
export function CasePage() {
  const { ticketId = "" } = useParams({ strict: false });
  if (!isInsiderCaseId(ticketId)) return <NotFound ticketId={ticketId} />;
  return <CaseLoader key={ticketId} ticketId={ticketId} />;
}

function CaseLoader({ ticketId }: { ticketId: string }) {
  const t = useT();
  const found = useQuery(caseQueryOptions(ticketId));
  const refused = [403, 404].includes(errorStatus(found.error) ?? 0);

  if (found.data !== undefined) {
    return (
      <OutageProvider>
        <CaseView insiderCase={found.data} />
      </OutageProvider>
    );
  }
  if (found.isPending) {
    return (
      <p role="status" className={shared.muted}>
        {t("insider.loading")}
      </p>
    );
  }
  if (refused) return <StubOrNothing ticketId={ticketId} />;
  return (
    <div role="alert" className={shared.alert}>
      <p>{t("insider.loadError")}</p>
      <Button size="small" onClick={() => void found.refetch()}>
        {t("common.retry")}
      </Button>
    </div>
  );
}

/** A reader without a case read: the stub for the SOC (IR3), else nothing at all. */
function StubOrNothing({ ticketId }: { ticketId: string }) {
  const t = useT();
  const stub = useQuery(stubQueryOptions(ticketId));
  if (stub.isPending) {
    return (
      <p role="status" className={shared.muted}>
        {t("insider.stub.loading")}
      </p>
    );
  }
  if (stub.data === undefined) return <NotFound ticketId={ticketId} />;
  const s = stub.data;
  return (
    <div className={styles.page} data-testid="insider-stub">
      <PageHeader
        title={t("insider.title")}
        chips={
          <>
            <span className={mono}>{s.id}</span>
            <Chip tone="info">{t(`insider.state.${s.state}`)}</Chip>
          </>
        }
        description={t("insider.stub.intro")}
      />
      <section className={`${shared.workPanel} ${bevelRaised}`} aria-label={t("insider.facts")}>
        <dl className={styles.facts}>
          <dt>{t("insider.field.team")}</dt>
          <dd>{s.assignmentGroupId}</dd>
          <dt>{t("insider.field.state")}</dt>
          <dd>{t(`insider.state.${s.state}`)}</dd>
          <dt>{t("insider.field.created")}</dt>
          <dd>
            <DateTime iso={s.createdAt} />
          </dd>
          <dt>{t("insider.field.review")}</dt>
          <dd>
            <DateTime iso={s.reviewAt} />
          </dd>
        </dl>
      </section>
    </div>
  );
}

function NotFound({ ticketId }: { ticketId: string }) {
  const t = useT();
  return (
    <div role="alert" className={shared.panel}>
      <Heading level={1}>{t("insider.notFoundTitle")}</Heading>
      <p className={shared.muted}>{t("insider.notFoundBody", { ticketId })}</p>
    </div>
  );
}

function CaseView({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const now = useNow();
  const me = useQuery(meQueryOptions);
  const user = me.data?.user;
  const team = isOwningTeam(user, c.assignmentGroupId);
  const factsId = useId();
  const triggerId = useId();
  const descriptionId = useId();

  return (
    <div className={styles.page} data-testid="insider-case">
      <PageHeader
        title={t("insider.title")}
        chips={
          <>
            <span className={mono}>{c.ticketId}</span>
            <Chip tone="info">{t(`insider.state.${c.state}`)}</Chip>
            <Chip tone={c.classification === "cid" ? "danger" : "warning"}>
              {t(`insider.classification.${c.classification}`)}
            </Chip>
            {c.reviewOverdue ? <Warning>{t("insider.overdue")}</Warning> : null}
          </>
        }
        description={
          <>
            <span data-pseudonym={c.pseudonym.id}>
              {t("insider.subjectIs", { label: c.pseudonym.label })}
            </span>{" "}
            <span className={shared.muted}>{t("insider.disclaimer")}</span>
          </>
        }
      />
      {c.reveal != null ? <RevealBanner insiderCase={c} grant={c.reveal} /> : null}
      <OutageNotice />
      {c.reviewOverdue ? (
        <p role="status" className={styles.notice}>
          {t("insider.overdueHint")}
        </p>
      ) : null}

      <section className={`${shared.workPanel} ${bevelRaised}`} aria-labelledby={factsId}>
        <Heading level={2} id={factsId}>
          {t("insider.facts")}
        </Heading>
        <dl className={styles.facts}>
          <dt>{t("insider.field.subject")}</dt>
          <dd data-pseudonym={c.pseudonym.id}>{c.pseudonym.label}</dd>
          <dt>{t("insider.field.team")}</dt>
          <dd>{c.assignmentGroupId}</dd>
          <dt>{t("insider.field.assignee")}</dt>
          <dd>{c.assigneeId ?? t("insider.field.unassigned")}</dd>
          <dt>{t("insider.field.openedBy")}</dt>
          <dd>{c.openedBy}</dd>
          <dt>{t("insider.field.opened")}</dt>
          <dd>
            <DateTime iso={c.openedAt} />
          </dd>
          <dt>{t("insider.field.review")}</dt>
          <dd className={styles.line}>
            <DateTime iso={c.reviewAt} />
            {c.state !== "closed" ? (
              <DueClock dueAt={c.reviewAt} now={now} warnWithinDays={7} />
            ) : null}
          </dd>
          <dt>{t("insider.field.legalEntity")}</dt>
          <dd>{c.legalEntityId}</dd>
          {team ? (
            <>
              <dt>{t("insider.field.earlier")}</dt>
              <dd className={styles.line}>
                {(c.earlierCases ?? []).length === 0
                  ? t("insider.field.noEarlier")
                  : (c.earlierCases ?? []).map((id) => <CaseRef key={id} ticketId={id} />)}
              </dd>
            </>
          ) : null}
        </dl>
      </section>

      <CaseHolds ticketId={c.ticketId} holdIds={c.legalHoldIds ?? []} />

      <section className={`${shared.workPanel} ${bevelRaised}`} aria-labelledby={triggerId}>
        <Heading level={2} id={triggerId}>
          {t("insider.trigger.title")}
        </Heading>
        <dl className={styles.facts}>
          <dt>{t("insider.trigger.kind")}</dt>
          <dd>{t(`insider.trigger.${c.trigger.kind}`)}</dd>
          <dt>{t("insider.trigger.reference")}</dt>
          <dd>
            <TriggerRef reference={c.trigger.reference} />
          </dd>
          <dt>{t("insider.trigger.summary")}</dt>
          <dd>
            <PlainText value={c.trigger.summary} masked={c.trigger.masked} block />
          </dd>
        </dl>
        <p className={shared.muted}>{t("insider.trigger.recorded")}</p>
      </section>

      <section className={`${shared.workPanel} ${bevelRaised}`} aria-labelledby={descriptionId}>
        <Heading level={2} id={descriptionId}>
          {t("insider.description.title")}
        </Heading>
        <CaseDescription insiderCase={c} />
      </section>

      <Classification insiderCase={c} user={user} />
      <StartApprovals insiderCase={c} user={user} />
      <Workflow insiderCase={c} user={user} />
      <Reveals insiderCase={c} user={user} />
      <CollectionRequests insiderCase={c} user={user} />
      <ExtensionRequests insiderCase={c} user={user} />
      {team ? <Evidence insiderCase={c} /> : null}
      <Activity insiderCase={c} mayComment={team && worksCase(user, c)} />
    </div>
  );
}

function CaseDescription({ insiderCase: c }: { insiderCase: InsiderCase }) {
  const t = useT();
  const text = c.descriptionMd ?? "";
  if (c.masked === true && text !== "") return <MaskedText block />;
  if (text.trim() === "") return <p className={shared.muted}>{t("insider.description.none")}</p>;
  return <MarkdownHtml html={c.descriptionHtml ?? ""} fallbackText={text} />;
}
