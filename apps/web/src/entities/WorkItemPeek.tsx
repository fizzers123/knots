import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useId, useRef, type ReactNode } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { mono } from "../styles/classes";
import { Badge, CidPlaceholder, EntityLink, label, priorityTone, useNow } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { MaskedOr } from "../ticket/MaskedOr";
import { AccessPanel } from "../ticket/panels/AccessPanel";
import { EmailPanel } from "../ticket/panels/EmailPanel";
import { EndpointPanel } from "../ticket/panels/EndpointPanel";
import { IdentityPanel } from "../ticket/panels/IdentityPanel";
import type { JsonRecord } from "../ticket/json";
import { NetworkPanel } from "../ticket/panels/NetworkPanel";
import { OverviewPanel } from "../ticket/panels/OverviewPanel";
import { SandboxPanel } from "../ticket/panels/SandboxPanel";
import { VulnerabilitiesPanel } from "../ticket/panels/VulnerabilitiesPanel";
import { usePeople } from "../ticket/people";
import {
  assignmentGroupsQueryOptions,
  connectorsQueryOptions,
  ticketContextQueryOptions,
  ticketQueryOptions,
} from "../ticket/queries";
import { SectionFrame } from "../ticket/SectionFrame";
import { SlaChip } from "../ticket/SlaChip";
import { SummaryStrip } from "../ticket/SummaryStrip";
import { visibleTabs } from "../ticket/tabs";
import { affectedUser, ticketSource } from "../ticket/TicketHeader";
import type { ConnectorStatus, ContextSection, SectionKind, Ticket } from "../ticket/types";
import { isCase } from "../ticket/workflow";
import { Button, buttonClassName } from "../ui";
import { BackLink } from "./EntityPanel";
import styles from "./WorkItemPeek.module.css";
import { workItemPageTarget } from "./navigation";
import { ViewBoundary } from "./ViewBoundary";

const PANELS: Readonly<Record<SectionKind, (props: { data: JsonRecord }) => ReactNode>> = {
  endpoint: EndpointPanel,
  network: NetworkPanel,
  email: EmailPanel,
  sandbox: SandboxPanel,
  identity_risk: IdentityPanel,
  vulnerabilities: VulnerabilitiesPanel,
  access: AccessPanel,
};

/**
 * The section the peek shows: for a case its first context section (the first tab after
 * the overview, "Endpoint"); for every other type its details (the overview, which is the
 * first and often the only tab of a request).
 */
export function firstSection(
  ticket: Pick<Ticket, "type">,
  sections: readonly ContextSection[] | undefined,
): SectionKind | "overview" {
  if (!isCase(ticket.type)) return "overview";
  return visibleTabs(ticket, sections).find((tab) => tab !== "overview") ?? "overview";
}

export interface WorkItemPeekProps {
  ticketId: string;
  /** Entities walked through before the peek, oldest first ("Back to <entity>"). */
  trail: readonly string[];
  /** The id of the title, which names the drawer. */
  titleId: string;
}

/**
 * The side peek (RD-011, ADR 0020 U3): a linked work item next to the case, with its
 * header, its summary strip (cases) and its first context section, all read only.
 *
 * - It reads through the same calls as the work item page (`getTicket`, then
 *   `getTicketContext`; the same query keys, so the caches are shared) and shows the same
 *   refusal when the API refuses: a work item the person cannot read reads "Work item not
 *   found" here and on the page alike.
 * - Masked client data stays masked: the ticket view's own components and placeholders
 *   render every value (NFR-07).
 * - Nothing in it approves, runs, assigns or changes a state: no workflow controls, no
 *   "Assign to me", no tag editing. "Open the page" leaves for that.
 *
 * Every peek lands keyboard and screen reader users on its title, as the drawer does. A
 * refusal shows the page's refusal word for word (TicketPage.tsx).
 */
export function WorkItemPeek({ ticketId, trail, titleId }: WorkItemPeekProps) {
  const t = useT();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const ticket = useQuery(ticketQueryOptions(ticketId));
  const context = useQuery({ ...ticketContextQueryOptions(ticketId), enabled: ticket.isSuccess });
  const refused = ticket.error instanceof ApiError && [403, 404].includes(ticket.error.status);

  useEffect(() => {
    headingRef.current?.focus({ preventScroll: true });
  }, [ticketId]);

  const data = ticket.data;
  const heading =
    data !== undefined ? (
      isMasked(data, "title") ? (
        <CidPlaceholder />
      ) : (
        data.title
      )
    ) : ticket.isPending ? (
      ticketId
    ) : (
      t(refused ? "ticket.page.notFoundTitle" : "ticket.page.errorTitle")
    );

  return (
    <article className={styles.peek} aria-labelledby={titleId}>
      <header className={styles.header}>
        <div className={styles.toolbar}>
          {trail.length > 0 ? <BackLink mode="overlay" trail={trail} /> : null}
          {refused ? null : (
            <Link
              {...workItemPageTarget(ticketId, trail)}
              className={buttonClassName("default", "small")}
            >
              {t("entities.peek.openPage")}
            </Link>
          )}
        </div>
        {data === undefined ? null : <HeaderChips ticket={data} />}
        <h2 id={titleId} ref={headingRef} tabIndex={-1} className={styles.title}>
          {heading}
        </h2>
        {data === undefined ? null : <HeaderFacts ticket={data} sections={context.data} />}
      </header>

      {data !== undefined ? (
        <PeekBody
          key={ticketId}
          ticket={data}
          sections={context.data}
          contextFailed={context.isError && context.data === undefined}
          onRetryContext={() => void context.refetch()}
          trail={trail}
        />
      ) : ticket.isPending ? (
        <p role="status" className={styles.muted}>
          {t("common.loading")}
        </p>
      ) : (
        <div role="alert" className={styles.refusal}>
          <p className={styles.muted}>
            {t(refused ? "ticket.page.notFoundBody" : "ticket.page.errorBody", { ticketId })}
          </p>
          {refused ? null : (
            <Button size="small" onClick={() => void ticket.refetch()}>
              {t("common.retry")}
            </Button>
          )}
        </div>
      )}
    </article>
  );
}

function HeaderChips({ ticket }: { ticket: Ticket }) {
  const t = useT();
  return (
    <p className={styles.chips}>
      <span className={`${mono} ${styles.ticketId}`}>{ticket.id}</span>
      <Badge>{label(t, "type", ticket.type)}</Badge>
      <Badge tone={ticket.classification === "internal" ? "neutral" : "warning"}>
        {label(t, "classification", ticket.classification)}
      </Badge>
    </p>
  );
}

/** The header's facts as the page shows them, without "Assign to me" or any control. */
function HeaderFacts({
  ticket,
  sections,
}: {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
}) {
  const t = useT();
  const now = useNow();
  const people = usePeople(ticket);
  const groups = useQuery(assignmentGroupsQueryOptions);
  const connectors = useQuery(connectorsQueryOptions);
  const group = groups.data?.find((g) => g.id === ticket.assignmentGroupId);
  const source = ticketSource(sections, connectors.data);
  const user = isCase(ticket.type) ? affectedUser(sections) : undefined;
  const assignee = ticket.assigneeId ?? undefined;

  return (
    <dl className={styles.facts}>
      <Fact term={t("ticket.header.state")}>
        <Badge tone="info">{label(t, "state", ticket.state)}</Badge>
      </Fact>
      <Fact term={t("ticket.header.severity")}>
        <MaskedOr ticket={ticket} field="priority">
          {ticket.priority == null ? (
            t("ticket.header.notShown")
          ) : (
            <Badge tone={priorityTone(ticket.priority)}>
              {label(t, "priority", ticket.priority)}
            </Badge>
          )}
        </MaskedOr>
      </Fact>
      <Fact term={t("ticket.header.sla")}>
        <MaskedOr ticket={ticket} field="sla">
          <SlaChip clocks={ticket.sla ?? []} now={now} />
        </MaskedOr>
      </Fact>
      <Fact term={t("ticket.header.group")}>
        <MaskedOr ticket={ticket} field="assignmentGroupId">
          {group?.name ?? ticket.assignmentGroupId ?? t("ticket.header.notShown")}
        </MaskedOr>
      </Fact>
      <Fact term={t("ticket.assignment.assignee")}>
        <MaskedOr ticket={ticket} field="assigneeId">
          {assignee === undefined
            ? t("ticket.assignment.unassigned")
            : assignee === people.me
              ? t("ticket.assignment.me", { name: people.name(assignee) })
              : people.name(assignee)}
        </MaskedOr>
      </Fact>
      <Fact term={t("ticket.header.source")}>
        {source ??
          (ticket.requesterId == null
            ? t("ticket.header.sourceUnknown")
            : t("ticket.header.sourceRequest", { requester: people.name(ticket.requesterId) }))}
      </Fact>
      {user === undefined ? null : (
        <Fact term={t("ticket.header.affectedUser")}>
          <EntityLink entityId={user.entityId}>{user.name}</EntityLink>
        </Fact>
      )}
    </dl>
  );
}

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className={styles.fact}>
      <dt>{term}</dt>
      <dd>{children}</dd>
    </div>
  );
}

interface PeekBodyProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  contextFailed: boolean;
  onRetryContext: () => void;
  trail: readonly string[];
}

/**
 * The summary strip of a case and the first context section. A summary term or a tab
 * link in the peek opens the page at that tab: the peek has no tabs of its own.
 */
function PeekBody({ ticket, sections, contextFailed, onRetryContext, trail }: PeekBodyProps) {
  const t = useT();
  const navigate = useNavigate();
  const connectors = useQuery(connectorsQueryOptions);
  const sectionTitleId = useId();
  const kind = firstSection(ticket, sections);
  const openPageAtTab = (tab: SectionKind) =>
    void navigate(workItemPageTarget(ticket.id, trail, tab));
  const broken = <p className={styles.muted}>{t("ticket.section.broken")}</p>;

  return (
    <>
      {isCase(ticket.type) ? (
        <ViewBoundary fallback={broken}>
          <SummaryStrip
            ticket={ticket}
            sections={sections}
            connectors={connectors.data}
            onOpenTab={openPageAtTab}
          />
        </ViewBoundary>
      ) : null}
      <section className={styles.section} aria-labelledby={sectionTitleId}>
        <h3 id={sectionTitleId} className={styles.sectionTitle}>
          {kind === "overview" ? t("ticket.context.details") : t(`ticket.tab.${kind}`)}
        </h3>
        <ViewBoundary fallback={broken}>
          {kind === "overview" ? (
            <OverviewPanel
              ticket={ticket}
              sections={sections}
              connectors={connectors.data}
              onOpenTab={openPageAtTab}
            />
          ) : (
            <FirstContextSection
              kind={kind}
              sections={sections}
              connectors={connectors.data}
              failed={contextFailed}
              onRetry={onRetryContext}
            />
          )}
        </ViewBoundary>
      </section>
    </>
  );
}

function FirstContextSection({
  kind,
  sections,
  connectors,
  failed,
  onRetry,
}: {
  kind: SectionKind;
  sections: readonly ContextSection[] | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  failed: boolean;
  onRetry: () => void;
}) {
  const t = useT();
  if (failed) {
    return (
      <div role="alert" className={styles.refusal}>
        <p>{t("ticket.context.error")}</p>
        <Button size="small" onClick={onRetry}>
          {t("common.retry")}
        </Button>
      </div>
    );
  }
  if (sections === undefined) {
    return (
      <p role="status" className={styles.muted}>
        {t("common.loading")}
      </p>
    );
  }
  const section = sections.find((s) => s.kind === kind);
  const Panel = PANELS[kind];
  return (
    <SectionFrame section={section} connectors={connectors}>
      <Panel data={section?.data ?? {}} />
    </SectionFrame>
  );
}
