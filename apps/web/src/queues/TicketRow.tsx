import { Link, useNavigate } from "@tanstack/react-router";
import type { ApprovalDecision } from "@vibesoar/contracts-ts";
import type { MouseEvent, ReactNode } from "react";

import { useT } from "../i18n";
import { isTestItem, type Tag } from "../tags/model";
import { TagList } from "../tags/TagChip";
import { useDateTimeFormat } from "../shell/format";
import { routePaths } from "../shell/paths";
import { mono } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { anyMasked, ASSIGNMENT_FIELDS } from "../ticket/MaskedOr";
import {
  Chip,
  Classification,
  CLASSIFICATIONS,
  Button,
  Severity,
  SEVERITIES,
  type ClassificationLevel,
  type SeverityLevel,
} from "../ui";
import type { ColumnId } from "./columns";
import { Disclosure } from "./Disclosure";
import { classificationLabel, priorityLabel, stateLabel, typeLabel } from "./labels";
import { canAssignToMe, canDecide } from "./permissions";
import styles from "./QueuePage.module.css";
import type { Ticket, User } from "./queries";
import { SlaBadge } from "./SlaBadge";

export interface TicketRowProps {
  ticket: Ticket;
  /** Visible columns in order; the actions cell always comes last. */
  columns: readonly ColumnId[];
  /** Team name for an assignment group id (the id while names are unknown). */
  teamName: (groupId: string) => string;
  personName: (userId: string) => string;
  /** The signed-in user; undefined while unknown, which offers no actions. */
  user: User | undefined;
  now: number;
  /** The tag catalog for the tag column's labels (IDs while unknown). */
  tags?: readonly Tag[] | undefined;
  /** "Assign to me": straight away when unassigned, after a question when a colleague has it. */
  onAssign: (ticket: Ticket, trigger: HTMLElement) => void;
  /** This row's assignment is being saved. */
  assigning?: boolean;
  onDecide: (ticket: Ticket, decision: ApprovalDecision, trigger: HTMLElement) => void;
  /**
   * The row is in "Waiting for my approval": routed steps of employees are offered, and
   * Approve and Reject stay visible in the row (deciding is what this list is for).
   */
  routedApprovals?: boolean;
}

const INTERACTIVE = "a, button, input, textarea, select, label";

type MaskedField = NonNullable<Ticket["maskedFields"]>[number];

/** The ticket field behind each column that the API may mask (AN-083): such a cell shows
 * the placeholder when the row's `maskedFields` names the field, never the value sent. */
const MASKED_COLUMNS: Partial<Record<ColumnId, MaskedField>> = {
  priority: "priority",
  team: "assignmentGroupId",
  assignee: "assigneeId",
  updated: "updatedAt",
  due: "dueAt",
  sla: "sla",
  tags: "tags",
};

const isSeverity = (value: string): value is SeverityLevel =>
  (SEVERITIES as readonly string[]).includes(value);
const isClassification = (value: string): value is ClassificationLevel =>
  (CLASSIFICATIONS as readonly string[]).includes(value);

/**
 * The element focus returns to after a dialog opened from a row: the row menu's button when
 * the action came from the menu (its items are hidden once the menu closes).
 */
function menuButton(item: HTMLElement): HTMLElement {
  const menu = item.closest("[role=group]")?.parentElement;
  return menu?.querySelector<HTMLElement>(":scope > button[aria-expanded]") ?? item;
}

export function ticketTitleId(ticketId: string): string {
  return `queue-ticket-${ticketId}-title`;
}

/** Selects the ID link of every row; keyboard navigation moves between them. */
export const ROW_LINK_SELECTOR = "a[data-row-link]";

export function TicketRow({
  ticket,
  columns,
  teamName,
  personName,
  user,
  now,
  onAssign,
  assigning = false,
  onDecide,
  routedApprovals = false,
  tags,
}: TicketRowProps) {
  const t = useT();
  const navigate = useNavigate();
  const format = useDateTimeFormat();

  /**
   * The ID link is the keyboard path into the ticket; a click anywhere else on the row does the
   * same for pointer users. Controls inside the row keep their own role.
   */
  const openTicketOnRowClick = (event: MouseEvent<HTMLTableRowElement>) => {
    if (event.target instanceof Element && event.target.closest(INTERACTIVE) !== null) return;
    if ((window.getSelection()?.toString() ?? "") !== "") return;
    void navigate({ to: routePaths.ticket, params: { ticketId: ticket.id } });
  };

  const showAssign = canAssignToMe(ticket, user) && !anyMasked(ticket, ASSIGNMENT_FIELDS);
  const showDecide = canDecide(ticket, user, routedApprovals);

  const none = <span className={styles.none}>{t("queues.value.none")}</span>;
  const time = (value: string | null | undefined) =>
    value === null || value === undefined ? (
      none
    ) : (
      <time dateTime={value}>{format.format(new Date(value))}</time>
    );
  const meta = (column: ColumnId, content: ReactNode, extra?: string) => (
    <td
      key={column}
      className={[styles.cell, styles.metaCell, extra].filter(Boolean).join(" ")}
      data-label={t(`queues.column.${column}`)}
    >
      {content}
    </td>
  );

  const cell = (column: ColumnId): ReactNode => {
    const masked = MASKED_COLUMNS[column];
    if (masked !== undefined && isMasked(ticket, masked)) return meta(column, <CidPlaceholder />);
    switch (column) {
      case "id":
        return (
          <td key={column} className={`${styles.cell} ${styles.idCell}`}>
            <Link
              to={routePaths.ticket}
              params={{ ticketId: ticket.id }}
              className={`${mono} ${styles.ticketLink}`}
              aria-describedby={ticketTitleId(ticket.id)}
              data-row-link=""
            >
              {ticket.id}
            </Link>
          </td>
        );
      case "title":
        return (
          <td key={column} className={`${styles.cell} ${styles.titleCell}`}>
            <TicketTitle ticket={ticket} />
            {ticket.watching === true && (
              <span className={`${styles.badge} ${styles.watching}`}>{t("queues.watching")}</span>
            )}
          </td>
        );
      case "type":
        return meta(column, typeLabel(t, ticket.type));
      case "state":
        return meta(column, <Chip>{stateLabel(t, ticket.state)}</Chip>);
      case "priority":
        return meta(column, <PriorityValue priority={ticket.priority} />);
      case "team":
        return meta(
          column,
          ticket.assignmentGroupId == null ? (
            <span className={styles.none}>{t("queues.value.none")}</span>
          ) : (
            teamName(ticket.assignmentGroupId)
          ),
        );
      case "assignee":
        return meta(
          column,
          ticket.assigneeId == null ? (
            <span className={styles.none}>{t("queues.value.unassigned")}</span>
          ) : (
            personName(ticket.assigneeId)
          ),
        );
      case "updated":
        return meta(column, time(ticket.updatedAt), styles.timeCell);
      case "due":
        return meta(column, time(ticket.dueAt), styles.timeCell);
      case "created":
        return meta(column, time(ticket.createdAt), styles.timeCell);
      case "classification":
        return meta(
          column,
          isClassification(ticket.classification) ? (
            <Classification
              value={ticket.classification}
              label={classificationLabel(t, ticket.classification)}
            />
          ) : (
            classificationLabel(t, ticket.classification)
          ),
        );
      case "sla":
        return (
          <td
            key={column}
            className={`${styles.cell} ${styles.slaCell}`}
            data-label={t("queues.column.sla")}
          >
            <SlaBadge clocks={ticket.sla} now={now} />
          </td>
        );
      case "tags":
        return (
          <td
            key={column}
            className={`${styles.cell} ${styles.metaCell} ${styles.tagsCell}`}
            data-label={t("queues.column.tags")}
          >
            {(ticket.tags ?? []).length === 0 ? (
              none
            ) : (
              <TagList
                tagIds={ticket.tags}
                catalog={tags}
                label={t("queues.tags.listLabel", { id: ticket.id })}
              />
            )}
          </td>
        );
    }
  };

  return (
    <tr
      className={styles.row}
      onClick={openTicketOnRowClick}
      data-closed={(ticket.closedAt ?? null) !== null}
      data-test-item={isTestItem(ticket.tags)}
    >
      {columns.map(cell)}
      <td className={`${styles.cell} ${styles.actionsCell}`}>
        {showDecide && routedApprovals && (
          <div className={styles.actions}>
            <DecideButtons ticket={ticket} onDecide={onDecide} />
          </div>
        )}
        {(showAssign || (showDecide && !routedApprovals)) && (
          <Disclosure
            label={t("queues.rowActions", { id: ticket.id })}
            icon={<span aria-hidden="true">{t("queues.rowActions.icon")}</span>}
            align="end"
            floating
          >
            <div className={styles.menuItems}>
              {showAssign && (
                <button
                  type="button"
                  className={styles.menuItem}
                  aria-label={t("queues.assign.actionFor", { id: ticket.id })}
                  disabled={assigning}
                  data-closes-menu=""
                  onClick={(event) => onAssign(ticket, menuButton(event.currentTarget))}
                >
                  {assigning ? t("queues.assign.pending") : t("queues.assign.action")}
                </button>
              )}
              {showDecide && !routedApprovals && (
                <DecideButtons ticket={ticket} onDecide={onDecide} menu />
              )}
            </div>
          </Disclosure>
        )}
      </td>
    </tr>
  );
}

/**
 * The title, clamped to at most two lines; the whole title is in the DOM and in the tooltip.
 * A masked title (its `maskedFields`, AN-083) is the placeholder, never the API's value.
 */
function TicketTitle({ ticket }: { ticket: Ticket }) {
  const t = useT();
  return isMasked(ticket, "title") ? (
    <span id={ticketTitleId(ticket.id)} className={styles.titleText} title={t("ticket.cid.label")}>
      <CidPlaceholder />
    </span>
  ) : (
    <span id={ticketTitleId(ticket.id)} className={styles.titleText} title={ticket.title}>
      {ticket.title}
    </span>
  );
}

/**
 * The priority cell's content. The requester view has no priority and no team (ADR 0012), so
 * it shows "none". A severity is a dot plus the word: never colour alone (ADR 0020 U1).
 */
function PriorityValue({ priority }: { priority: Ticket["priority"] }) {
  const t = useT();
  if (priority == null) return <span className={styles.none}>{t("queues.value.none")}</span>;
  if (isSeverity(priority)) return <Severity level={priority} label={priorityLabel(t, priority)} />;
  return <span className={styles.badge}>{priorityLabel(t, priority)}</span>;
}

function DecideButtons({
  ticket,
  onDecide,
  menu = false,
}: {
  ticket: Ticket;
  onDecide: TicketRowProps["onDecide"];
  /** Inside the row menu: plain menu items instead of coloured buttons. */
  menu?: boolean;
}) {
  const t = useT();
  return (
    <>
      {menu ? (
        <button
          type="button"
          className={styles.menuItem}
          data-closes-menu=""
          aria-label={t("queues.decide.approveFor", { id: ticket.id })}
          onClick={(event) => onDecide(ticket, "approve", menuButton(event.currentTarget))}
        >
          {t("queues.decide.approve")}
        </button>
      ) : (
        <Button
          variant="primary"
          size="small"
          aria-label={t("queues.decide.approveFor", { id: ticket.id })}
          onClick={(event) => onDecide(ticket, "approve", event.currentTarget)}
        >
          {t("queues.decide.approve")}
        </Button>
      )}
      {menu ? (
        <button
          type="button"
          className={`${styles.menuItem} ${styles.menuDanger}`}
          data-closes-menu=""
          aria-label={t("queues.decide.rejectFor", { id: ticket.id })}
          onClick={(event) => onDecide(ticket, "reject", menuButton(event.currentTarget))}
        >
          {t("queues.decide.reject")}
        </button>
      ) : (
        <Button
          size="small"
          className={styles.danger}
          aria-label={t("queues.decide.rejectFor", { id: ticket.id })}
          onClick={(event) => onDecide(ticket, "reject", event.currentTarget)}
        >
          {t("queues.decide.reject")}
        </Button>
      )}
    </>
  );
}
