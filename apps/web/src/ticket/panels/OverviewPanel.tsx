import { useQuery } from "@tanstack/react-query";
import type { TicketMaskedField } from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";

import { useT } from "../../i18n";
import { Description } from "../Description";
import { CidPlaceholder, DateTime, label, TicketLink } from "../format";
import { isMasked } from "../masked";
import { usePeople } from "../people";
import { workflowsQueryOptions } from "../queries";
import styles from "../TicketPage.module.css";
import type { ConnectorStatus, ContextSection, SectionKind, Ticket, Workflow } from "../types";
import { closedStates, decisionState, isRequest, workflowFor } from "../workflow";
import { Card, Facts } from "./kit";

export interface OverviewPanelProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  onOpenTab: (kind: SectionKind) => void;
}

/**
 * Overview: the description (markdown) and the work item's details. Requests and reviews
 * also show where they stand in their approval workflow and what provenance means for
 * them. The case findings moved to the summary strip above the tabs (SummaryStrip.tsx).
 */
export function OverviewPanel({ ticket }: OverviewPanelProps) {
  const t = useT();
  const people = usePeople(ticket);
  const workflows = useQuery(workflowsQueryOptions);
  const workflow = workflowFor(workflows.data, ticket.type);
  const person = (login: string | null | undefined) =>
    login == null ? undefined : people.name(login);
  const shown = (field: TicketMaskedField, value: ReactNode) =>
    isMasked(ticket, field) ? <CidPlaceholder /> : value;

  return (
    <>
      <Card title={t("ticket.overview.description")}>
        <Description ticket={ticket} />
        <Facts
          facts={[
            { term: "ticket.overview.type", value: label(t, "type", ticket.type) },
            {
              term: "ticket.overview.classification",
              value: label(t, "classification", ticket.classification),
            },
            {
              term: "ticket.overview.requester",
              value: shown("requesterId", person(ticket.requesterId)),
            },
            {
              term: "ticket.overview.createdBy",
              value: shown(
                "createdBy",
                ticket.createdBy === ticket.requesterId ? undefined : person(ticket.createdBy),
              ),
            },
            {
              term: "ticket.overview.parent",
              value: shown(
                "parentId",
                ticket.parentId == null ? undefined : <TicketLink ticketId={ticket.parentId} />,
              ),
            },
            { term: "ticket.overview.created", value: <DateTime value={ticket.createdAt} /> },
            {
              term: "ticket.overview.updated",
              value: shown(
                "updatedAt",
                ticket.updatedAt == null ? undefined : <DateTime value={ticket.updatedAt} />,
              ),
            },
            {
              term: "ticket.overview.due",
              value: shown(
                "dueAt",
                ticket.dueAt == null ? undefined : <DateTime value={ticket.dueAt} />,
              ),
            },
          ]}
        />
      </Card>

      {isRequest(ticket.type) && workflow !== undefined ? (
        <>
          <Card title={t("ticket.request.progress")}>
            <RequestSteps ticket={ticket} workflow={workflow} />
          </Card>
          <Card title={t("ticket.provenance.title")}>
            <p>{t("ticket.request.provenance", { ticketId: ticket.id })}</p>
          </Card>
        </>
      ) : null}
    </>
  );
}

/** The request's way through its workflow: done, current and upcoming steps. */
function RequestSteps({ ticket, workflow }: { ticket: Ticket; workflow: Workflow }) {
  const t = useT();
  const closed = closedStates(workflow);
  const open = workflow.states.filter((s) => !closed.includes(s));
  const end = closed.includes(ticket.state) ? ticket.state : closed[closed.length - 1];
  const steps = end === undefined ? open : [...open, end];
  const current = steps.indexOf(ticket.state);
  return (
    <>
      <ol className={styles.steps}>
        {steps.map((state, index) => {
          const phase = index < current ? "done" : index === current ? "current" : "upcoming";
          return (
            <li
              key={state}
              className={styles.step}
              data-phase={phase}
              aria-current={phase === "current" ? "step" : undefined}
            >
              <span>{label(t, "state", state)}</span>
              <span className={styles.muted}>{t(`ticket.request.phase.${phase}`)}</span>
            </li>
          );
        })}
      </ol>
      {ticket.state === decisionState(ticket.type) ? (
        <p className={styles.muted}>{t("ticket.request.waiting")}</p>
      ) : null}
    </>
  );
}
