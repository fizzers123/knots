import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { reportingSummary } from "../compliance";
import { readsAuditTrail } from "../home/menu";
import { useT, type Translate } from "../i18n";
import { routePaths } from "../shell/paths";
import { bevelRaised } from "../styles/classes";
import { TestItemBanner } from "../tags/TestItemBanner";
import { TicketTags } from "../tags/TicketTags";
import { isMasked } from "./masked";
import { buttonClassName, Chip, Classification, PageHeader, Severity, SEVERITIES } from "../ui";
import { CidPlaceholder, EntityLink, label, useNow } from "./format";
import { rec, records, str } from "./json";
import { connectorName } from "./SectionFrame";
import { Slot } from "./slots";
import styles from "./TicketPage.module.css";
import type {
  AssignmentGroup,
  ConnectorStatus,
  ContextSection,
  ReportingObligation,
  ReportingRegime,
  Ticket,
  Workflow,
} from "./types";
import { mayWorkTicket, WorkflowControls } from "./WorkflowControls";
import { meQueryOptions } from "./queries";
import { AssignToMeButton, type AssignToMe } from "./AssignToMe";
import { WatchButton, watchOffer } from "./WatchButton";
import type { People } from "./people";
import { MaskedOr } from "./MaskedOr";
import { SlaChip } from "./SlaChip";
import { isCase } from "./workflow";

/** The product that raised the ticket: the endpoint section's source when it holds alerts. */
export function ticketSource(
  sections: readonly ContextSection[] | undefined,
  connectors: readonly ConnectorStatus[] | undefined,
): string | undefined {
  const endpoint = sections?.find((s) => s.kind === "endpoint");
  const hasAlerts = records(rec(endpoint?.data).devices).some((d) => records(d.alerts).length > 0);
  if (endpoint?.source === null || endpoint?.source === undefined || !hasAlerts) return undefined;
  return connectorName(connectors, endpoint.source);
}

/** The user the incident is about: alert user, else the riskiest IdP user, else logged-on user. */
export function affectedUser(
  sections: readonly ContextSection[] | undefined,
): { entityId: string; name: string } | undefined {
  const data = (kind: ContextSection["kind"]) => rec(sections?.find((s) => s.kind === kind)?.data);
  const identities = records(data("identity_risk").users);
  const nameOf = (entityId: string) =>
    str(rec(identities.find((u) => str(u.userId) === entityId)?.user).displayName) ??
    entityId.replace(/^user:/, "");
  for (const device of records(data("endpoint").devices)) {
    for (const alert of records(device.alerts)) {
      const login = str(rec(alert.relatedUser).userName);
      if (login !== undefined) return { entityId: `user:${login}`, name: nameOf(`user:${login}`) };
    }
  }
  const first = str(identities[0]?.userId);
  if (first !== undefined) return { entityId: first, name: nameOf(first) };
  for (const device of records(data("endpoint").devices)) {
    const login = str(records(rec(device.machine).loggedOnUsers)[0]?.accountName);
    if (login !== undefined) return { entityId: `user:${login}`, name: nameOf(`user:${login}`) };
  }
  return undefined;
}

/**
 * Only an urgent reporting duty is in the header: a regime that applies with a deadline
 * overdue or due within a day. Everything else is in the rail's collapsed card.
 */
function ReportingChip({
  obligations,
  regimes,
  now,
  t,
}: {
  obligations: readonly ReportingObligation[] | undefined;
  regimes: readonly ReportingRegime[] | undefined;
  now: number;
  t: Translate;
}) {
  if (obligations === undefined || obligations.length === 0) return null;
  const summary = reportingSummary(obligations, regimes, now, t);
  if (!summary.urgent) return null;
  return (
    <a href="#ticket-rail-reporting" className={styles.chipLink}>
      <Chip tone="danger">{summary.text}</Chip>
    </a>
  );
}

/** The work item's severity as a dot plus the word; a value outside the scale as a chip. */
function SeverityValue({ priority, t }: { priority: string; t: Translate }) {
  const level = SEVERITIES.find((candidate) => candidate === priority);
  const text = label(t, "priority", priority);
  return level === undefined ? <Chip>{text}</Chip> : <Severity level={level} label={text} />;
}

/**
 * "Audit trail" for the people who read the audit trail today (the menu's rule, internal
 * audit only): the existing `/audit` page filtered to this work item's records.
 */
function AuditTrailAction({ ticketId, roles }: { ticketId: string; roles: readonly string[] }) {
  const t = useT();
  if (!readsAuditTrail(roles)) return null;
  return (
    <Link
      to={routePaths.audit}
      search={{ resource: `ticket:${ticketId}` }}
      className={buttonClassName("default", "small")}
    >
      {t("ticket.header.auditTrail")}
    </Link>
  );
}

export interface TicketHeaderProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  groups: readonly AssignmentGroup[] | undefined;
  obligations: readonly ReportingObligation[] | undefined;
  regimes: readonly ReportingRegime[] | undefined;
  workflow: Workflow | undefined;
  workflowLoading: boolean;
  people: People;
  assign: AssignToMe;
}

/** The source fact names the connector (``source``) or, without one, the requester: either
 * masked for the caller shows the placeholder (AN-085). */
function sourceMasked(ticket: Ticket, source: string | undefined): boolean {
  return isMasked(ticket, "source") || (source === undefined && isMasked(ticket, "requesterId"));
}

/**
 * Ticket header, a raised panel around the kit's PageHeader (ADR 0020 U3): the striped test
 * item banner (tag `testing`); ID, type, classification and the reporting chip; the title
 * with "Audit trail" for internal audit; the tags with "Add tag"; one row of facts (state,
 * severity, the next SLA deadline, team, assignee with "Assign to me", source and, for
 * cases, the affected user); then the workflow controls and the `header.actions` slot.
 * Watch and Stop watching sit beside "Audit trail" (AN-063, `WatchButton`).
 */
export function TicketHeader(props: TicketHeaderProps) {
  const { ticket, sections, connectors, groups, obligations, regimes, people, assign } = props;
  const t = useT();
  const group = groups?.find((g) => g.id === ticket.assignmentGroupId);
  const source = ticketSource(sections, connectors);
  const user = isCase(ticket.type) ? affectedUser(sections) : undefined;
  const now = useNow();
  const assignee = ticket.assigneeId ?? undefined;
  const me = useQuery(meQueryOptions);

  return (
    <div className={`${bevelRaised} ${styles.header}`}>
      <PageHeader
        chips={
          <>
            <div className={styles.bannerRow}>
              <TestItemBanner tagIds={ticket.tags} />
            </div>
            <span className={styles.ticketId}>{ticket.id}</span>
            <Chip>{label(t, "type", ticket.type)}</Chip>
            <Classification
              value={ticket.classification}
              label={label(t, "classification", ticket.classification)}
            />
            <ReportingChip obligations={obligations} regimes={regimes} now={now} t={t} />
          </>
        }
        title={isMasked(ticket, "title") ? <CidPlaceholder /> : ticket.title}
        actions={
          me.data === undefined && watchOffer(ticket) === null ? undefined : (
            <>
              <WatchButton ticket={ticket} />
              {me.data === undefined ? null : (
                <AuditTrailAction ticketId={ticket.id} roles={me.data.user.roles} />
              )}
            </>
          )
        }
      >
        <TicketTags
          ticketId={ticket.id}
          tagIds={ticket.tags}
          roles={me.data?.user.roles}
          canEdit={mayWorkTicket(me.data?.user, ticket) && !isMasked(ticket, "tags")}
        />
        {isMasked(ticket, "tags") ? <CidPlaceholder /> : null}

        <dl className={styles.headerFacts}>
          <div className={styles.headerFact}>
            <dt>{t("ticket.header.state")}</dt>
            <dd>
              <Chip>{label(t, "state", ticket.state)}</Chip>
            </dd>
          </div>
          <div className={styles.headerFact}>
            <dt>{t("ticket.header.severity")}</dt>
            <dd>
              <MaskedOr ticket={ticket} field="priority">
                {ticket.priority == null ? (
                  t("ticket.header.notShown")
                ) : (
                  <SeverityValue priority={ticket.priority} t={t} />
                )}
              </MaskedOr>
            </dd>
          </div>
          <div className={styles.headerFact}>
            <dt>{t("ticket.header.sla")}</dt>
            <dd>
              <MaskedOr ticket={ticket} field="sla">
                <SlaChip clocks={ticket.sla ?? []} now={now} />
              </MaskedOr>
            </dd>
          </div>
          <div className={styles.headerFact}>
            <dt>{t("ticket.header.group")}</dt>
            <dd>
              <MaskedOr ticket={ticket} field="assignmentGroupId">
                {group?.name ?? ticket.assignmentGroupId ?? t("ticket.header.notShown")}
              </MaskedOr>
            </dd>
          </div>
          <div className={styles.headerFact}>
            <dt>{t("ticket.assignment.assignee")}</dt>
            <dd className={styles.assigneeValue}>
              <span>
                <MaskedOr ticket={ticket} field="assigneeId">
                  {assignee === undefined
                    ? t("ticket.assignment.unassigned")
                    : assignee === people.me
                      ? t("ticket.assignment.me", { name: people.name(assignee) })
                      : people.name(assignee)}
                </MaskedOr>
              </span>
              <AssignToMeButton assign={assign} />
            </dd>
          </div>
          <div className={styles.headerFact}>
            <dt>{t("ticket.header.source")}</dt>
            <dd>
              {sourceMasked(ticket, source) ? (
                <CidPlaceholder />
              ) : (
                (source ??
                (ticket.requesterId === null || ticket.requesterId === undefined
                  ? t("ticket.header.sourceUnknown")
                  : t("ticket.header.sourceRequest", {
                      requester: people.name(ticket.requesterId),
                    })))
              )}
            </dd>
          </div>
          {user === undefined ? null : (
            <div className={styles.headerFact}>
              <dt>{t("ticket.header.affectedUser")}</dt>
              <dd>
                <EntityLink entityId={user.entityId}>{user.name}</EntityLink>
              </dd>
            </div>
          )}
        </dl>

        <div className={styles.headerActions}>
          <WorkflowControls
            ticket={ticket}
            workflow={props.workflow}
            loading={props.workflowLoading}
          />
          <Slot
            name="header.actions"
            ticket={ticket}
            sections={sections}
            failed={<p className={styles.muted}>{t("ticket.slot.failed")}</p>}
          />
        </div>
      </PageHeader>
    </div>
  );
}
