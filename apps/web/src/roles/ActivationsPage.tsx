import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { DateTime } from "../findings/shared";
import { useDisplayName } from "../shell/people";
import { mono } from "../styles/classes";
import { Button, Chip, DataTable, PageHeader, Window } from "../ui";
import { roleActivationsQueryOptions, type RoleActivation, ACTIVATIONS_LIMIT } from "./api";
import { useNow } from "./hooks";
import { activeRoleNames, roleLabelKey } from "./model";
import styles from "./Roles.module.css";

/** The status key of one row: active, how it ended, or "ended" for a lapsed time box. */
export function activationStatus(row: RoleActivation, now: number): string {
  if (row.endReason !== undefined && row.endReason !== null) {
    return `roles.page.status.${row.endReason}`;
  }
  if (row.endedAt === undefined || row.endedAt === null) {
    return Date.parse(row.expiresAt) > now
      ? "roles.page.status.active"
      : "roles.page.status.lapsed";
  }
  return "roles.page.status.lapsed";
}

/**
 * /roles/activations: "My role activations" (LV-041, `listRoleActivations`). The API lists
 * the caller's own; with the auditor role active it lists everyone's and records each read
 * in the audit trail (LV-040), so the page then says so and shows who.
 */
export function ActivationsPage() {
  const t = useT();
  const now = useNow(30_000);
  const name = useDisplayName();
  const me = useQuery(meQueryOptions);
  const auditor = me.data !== undefined && activeRoleNames(me.data).includes("auditor");
  const rows = useQuery(roleActivationsQueryOptions());
  const items = rows.data?.items ?? [];
  const title = t(auditor ? "roles.page.titleAll" : "roles.page.title");
  const column = (key: string) => t(`roles.page.col.${key}`);
  /** Reached from Working as ▾; the auditor's view of everyone's belongs to Compliance. */
  const breadcrumbSection = t(auditor ? "shell.nav.compliance" : "shell.nav.myWork");
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: breadcrumbSection }, { label: title }]}
        title={title}
        description={t(auditor ? "roles.page.introAuditor" : "roles.page.intro")}
      />
      <Window
        id="roles.activations"
        title={t("roles.page.window")}
        icon="history"
        note={t("roles.page.note")}
        initiallyActive
      >
        {rows.isPending ? (
          <p role="status" className={styles.muted}>
            {t("roles.page.loading")}
          </p>
        ) : rows.isError ? (
          <div role="alert" className={styles.alert}>
            <p>{t("roles.page.error")}</p>
            <Button onClick={() => void rows.refetch()}>{t("common.retry")}</Button>
          </div>
        ) : items.length === 0 ? (
          <p className={styles.muted}>{t("roles.page.empty")}</p>
        ) : (
          <>
            <DataTable label={t("roles.page.caption")} stack>
              <thead>
                <tr>
                  {auditor ? <th scope="col">{column("person")}</th> : null}
                  <th scope="col">{column("role")}</th>
                  <th scope="col">{column("started")}</th>
                  <th scope="col">{column("ends")}</th>
                  <th scope="col">{column("status")}</th>
                  <th scope="col">{column("justification")}</th>
                  <th scope="col">{column("ticket")}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((row) => {
                  const status = activationStatus(row, now);
                  return (
                    <tr key={row.id}>
                      {auditor ? <td data-label={column("person")}>{name(row.userId)}</td> : null}
                      <td data-label={column("role")}>{t(roleLabelKey(row.role))}</td>
                      <td data-label={column("started")}>
                        <DateTime iso={row.startedAt} />
                      </td>
                      <td data-label={column("ends")}>
                        <DateTime iso={row.endedAt ?? row.expiresAt} />
                      </td>
                      <td data-label={column("status")}>
                        <Chip tone={status === "roles.page.status.active" ? "success" : "neutral"}>
                          {t(status)}
                        </Chip>
                      </td>
                      <td data-label={column("justification")}>
                        {row.reason === "default"
                          ? t("roles.page.reason.default")
                          : (row.justification ?? t("roles.page.none"))}
                      </td>
                      <td data-label={column("ticket")}>
                        {row.ticketId === undefined || row.ticketId === null ? (
                          t("roles.page.none")
                        ) : (
                          <Link
                            to="/tickets/$ticketId"
                            params={{ ticketId: row.ticketId }}
                            className={mono}
                          >
                            {row.ticketId}
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </DataTable>
            {rows.data?.nextCursor !== undefined && rows.data.nextCursor !== null ? (
              <p className={styles.muted}>{t("roles.page.more", { count: ACTIVATIONS_LIMIT })}</p>
            ) : null}
          </>
        )}
      </Window>
    </div>
  );
}
