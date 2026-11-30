import type { ListTicketStubsParams, TicketStatusFilter } from "@vibesoar/contracts-ts";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useState } from "react";

import { DateTime } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { mono } from "../styles/classes";
import { assignmentGroupsQueryOptions } from "../ticket/queries";
import { Chip, PageHeader } from "../ui";
import styles from "./Insider.module.css";
import { teamName } from "./model";
import { insiderRoutePaths } from "./paths";
import { STUB_PAGE_SIZE, ticketStubsQueryOptions } from "./stubs";

const STATUSES = ["open", "closed", "all"] as const satisfies readonly TicketStatusFilter[];

/**
 * /insider-cases (AN-041, ADR 0029 IR3): the insider risk cases the API lists for the reader,
 * the menu entry of HR, Legal and the owning team. The list is `listTicketStubs` (AN-023),
 * which answers exactly the cases the reader may see: a case role's cases while named on
 * them or with a step of theirs pending, the owning team's, and stubs for the SOC readers.
 * Each row is the stub (id, "Insider risk case", team, state, created and review dates) and
 * links to the case page, which shows what the reader may read of the case. Nothing of a
 * case's subject is on this page. The team is shown by its name (AN-047; `listAssignmentGroups`,
 * any signed-in reader), by its id while the names load or if they fail. A failing list
 * shows one line (NFR-12).
 */
export function CasesPage() {
  const t = useT();
  const introId = useId();
  const [status, setStatus] = useState<(typeof STATUSES)[number]>("open");
  const query: ListTicketStubsParams = { type: ["insider_case"], status, limit: STUB_PAGE_SIZE };
  const stubs = useQuery(ticketStubsQueryOptions(query));
  const groups = useQuery(assignmentGroupsQueryOptions);
  const items = stubs.data?.items ?? [];

  return (
    <div className={styles.page}>
      <PageHeader
        title={t("insider.stub.rows")}
        description={
          <>
            <span id={introId}>{t("insider.cases.intro")}</span>{" "}
            <span className={shared.muted}>{t("insider.disclaimer")}</span>
          </>
        }
      />
      <label>
        <span className={shared.label}>{t("insider.cases.status")}</span>
        <select
          className={shared.select}
          value={status}
          onChange={(e) => {
            const found = STATUSES.find((s) => s === e.target.value);
            if (found !== undefined) setStatus(found);
          }}
        >
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {t(`insider.cases.status.${s}`)}
            </option>
          ))}
        </select>
      </label>
      {stubs.isPending ? (
        <p role="status" className={shared.muted}>
          {t("insider.stub.loading")}
        </p>
      ) : stubs.isError ? (
        <p role="alert" className={shared.muted} data-testid="insider-cases-error">
          {t("insider.cases.error")}
        </p>
      ) : items.length === 0 ? (
        <p className={shared.muted}>{t("insider.cases.empty")}</p>
      ) : (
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
              <span data-team={stub.assignmentGroupId}>
                {teamName(groups.data, stub.assignmentGroupId)}
              </span>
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
      )}
      {stubs.data?.nextCursor != null ? (
        <p className={shared.muted}>{t("insider.cases.more")}</p>
      ) : null}
    </div>
  );
}
