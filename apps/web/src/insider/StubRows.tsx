import type { ListQueueTicketsParams, ListTicketStubsParams } from "@vibesoar/contracts-ts";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useMemo } from "react";

import { DateTime } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { mono } from "../styles/classes";
import { Chip } from "../ui";
import styles from "./Insider.module.css";
import { insiderRoutePaths } from "./paths";
import { stubQueryFor, ticketStubsQueryOptions } from "./stubs";

export interface InsiderStubRowsProps {
  /** The list's own query (filters and sort), as it is sent to the list. */
  params: ListQueueTicketsParams;
  /** The team's name from its id (the list's team names), else the id. */
  teamName: (groupId: string) => string;
}

/**
 * The stub rows of insider cases beside a list's work items (AN-025 with AN-023, ADR 0029
 * IR3): "Insider risk case", its id, team, state, created and review dates, never more. The
 * rows come from `listTicketStubs` for the list's own query (the work item lists never
 * carry an `insider_case`), each row links to the case page, which shows the case to its
 * readers and the stub to everyone else who may see one. An error of the stub route
 * degrades these rows only, never the list above them (NFR-12).
 */
export function InsiderStubRows({ params, teamName }: InsiderStubRowsProps) {
  const query = useMemo(() => stubQueryFor(params), [params]);
  if (query === undefined) return null;
  return <Rows query={query} teamName={teamName} />;
}

/** A list, not a second table: the work item table stays the list's one table. */
function Rows({
  query,
  teamName,
}: {
  query: ListTicketStubsParams;
  teamName: (groupId: string) => string;
}) {
  const t = useT();
  const introId = useId();
  const stubs = useQuery(ticketStubsQueryOptions(query));
  if (stubs.isError) {
    return (
      <p role="status" className={shared.muted} data-testid="insider-stub-rows-error">
        {t("insider.stub.rowsError")}
      </p>
    );
  }
  const items = stubs.data?.items ?? [];
  if (items.length === 0) return null;
  return (
    <div data-testid="insider-stub-rows">
      <p id={introId} className={shared.muted}>
        {t("insider.stub.rowsIntro")}
      </p>
      <ul
        className={styles.items}
        aria-label={t("insider.stub.caption")}
        aria-describedby={introId}
      >
        {items.map((stub) => (
          <li key={stub.id} className={`${styles.item} ${styles.line}`} data-stub={stub.id}>
            <Link to={insiderRoutePaths.case} params={{ ticketId: stub.id }} className={mono}>
              {stub.id}
            </Link>
            <span>{t("insider.title")}</span>
            <span>{teamName(stub.assignmentGroupId)}</span>
            <Chip tone="info">{t(`insider.state.${stub.state}`)}</Chip>
            <span>
              {t("insider.field.created")} <DateTime iso={stub.createdAt} />
            </span>
            <span>
              {t("insider.field.review")} <DateTime iso={stub.reviewAt} />
            </span>
          </li>
        ))}
      </ul>
      {stubs.data?.nextCursor != null ? (
        <p className={shared.muted}>{t("insider.stub.more")}</p>
      ) : null}
    </div>
  );
}
