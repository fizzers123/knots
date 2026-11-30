import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { SuppressionState } from "@vibesoar/contracts-ts";
import { useState } from "react";

import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import { Dialog } from "../ticket/Dialog";
import { Button, PageHeader, Window } from "../ui";
import {
  suppressionKeys,
  suppressionsQueryOptions,
  suspendAll,
  type SuspendAllResult,
} from "./api";
import { CallError, StateChip, SuppressionLink, When, useMe } from "./parts";
import { isSocLead, MAX_REASON, oneLine, validText } from "./scope";
import { scopeText } from "./SuppressionPage";
import styles from "./Suppressions.module.css";

const STATES: readonly SuppressionState[] = [
  "requested",
  "active",
  "suspended",
  "expired",
  "ended",
  "rejected",
  "withdrawn",
  "lapsed",
];

/** The dry run's sentence: none, one or many, with their ids. */
export function countKey(count: number): string {
  if (count === 0) return "suppressions.suspendAll.count.zero";
  return count === 1 ? "suppressions.suspendAll.count.one" : "suppressions.suspendAll.count.other";
}

/**
 * The suppressions the caller may read (FT-030), by state, and the SOC lead's kill switch
 * (ADR 0025 S4, NFR-16): a reason, then a dry run that names every active suppression it
 * would suspend, then the confirmation. Nothing is suspended before the confirmation.
 */
export function SuppressionsPage() {
  const t = useT();
  const [state, setState] = useState<SuppressionState | "">("");
  const list = useQuery(
    suppressionsQueryOptions({ ...(state === "" ? {} : { state }), limit: 100 }),
  );
  const { me } = useMe();
  const items = list.data?.items ?? [];
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: t("suppressions.breadcrumb") },
          { label: t("suppressions.list.title") },
        ]}
        title={t("suppressions.list.title")}
        description={t("suppressions.list.intro")}
      />
      {isSocLead(me?.roles) ? <SuspendAll /> : null}
      <Window
        id="suppressions.list"
        title={t("suppressions.list.title")}
        icon="list"
        initiallyActive
      >
        <div className={styles.stack}>
          <label className={styles.field}>
            {t("suppressions.list.filter.state")}
            <select
              value={state}
              onChange={(e) => setState(e.target.value as SuppressionState | "")}
            >
              <option value="">{t("suppressions.list.filter.all")}</option>
              {STATES.map((s) => (
                <option key={s} value={s}>
                  {t(`suppressions.state.${s}`)}
                </option>
              ))}
            </select>
          </label>
          {list.isPending ? <p role="status">{t("suppressions.loading")}</p> : null}
          {list.isError ? (
            <p role="alert" className={styles.error}>
              {t("suppressions.loadError")}
            </p>
          ) : null}
          {list.isSuccess && items.length === 0 ? (
            <p className={styles.muted}>{t("suppressions.list.empty")}</p>
          ) : null}
          {items.length === 0 ? null : (
            <div className={styles.scroll}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th scope="col">{t("suppressions.list.col.id")}</th>
                    <th scope="col">{t("suppressions.list.col.state")}</th>
                    <th scope="col">{t("suppressions.list.col.scope")}</th>
                    <th scope="col">{t("suppressions.list.col.ticket")}</th>
                    <th scope="col">{t("suppressions.list.col.expires")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((s) => (
                    <tr key={s.id} data-suppression-id={s.id}>
                      <td>
                        <SuppressionLink id={s.id} />
                      </td>
                      <td>
                        <StateChip state={s.state} />
                      </td>
                      <td className={styles.code}>{scopeText(t, s.scope)}</td>
                      <td>
                        <Link to={routePaths.ticket} params={{ ticketId: s.ticketId }}>
                          {s.ticketId}
                        </Link>
                      </td>
                      <td>
                        <When iso={s.expiresAt} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Window>
    </div>
  );
}

export function SuspendAll() {
  const t = useT();
  const queryClient = useQueryClient();
  const [reason, setReason] = useState("");
  const [dry, setDry] = useState<SuspendAllResult | null>(null);
  const [done, setDone] = useState<number | null>(null);
  const check = useMutation({
    mutationFn: () => suspendAll(oneLine(reason), true),
    onSuccess: (result) => {
      setDone(null);
      setDry(result);
    },
  });
  const confirm = useMutation({
    mutationFn: () => suspendAll(oneLine(reason), false),
    onSuccess: async (result) => {
      setDry(null);
      setReason("");
      setDone((result.suspendedIds ?? []).length);
      await queryClient.invalidateQueries({ queryKey: suppressionKeys.all });
    },
  });
  const ids = dry?.suspendedIds ?? [];
  return (
    <Window id="suppressions.suspend-all" title={t("suppressions.suspendAll.title")} icon="alert">
      <div className={styles.form}>
        <p className={styles.muted}>{t("suppressions.suspendAll.intro")}</p>
        <label className={styles.field}>
          {t("suppressions.suspendAll.reason")}
          <textarea
            rows={2}
            maxLength={MAX_REASON}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <div className={styles.actions}>
          <Button disabled={!validText(reason) || check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? t("suppressions.sending") : t("suppressions.suspendAll.check")}
          </Button>
        </div>
        {check.isError ? <CallError error={check.error} /> : null}
        {done === null ? null : (
          <p role="status" className={styles.notice} data-testid="suspend-all-done">
            {t(
              done === 1
                ? "suppressions.suspendAll.done.one"
                : "suppressions.suspendAll.done.other",
              { count: done },
            )}
          </p>
        )}
      </div>
      {dry === null ? null : (
        <Dialog
          title={t("suppressions.suspendAll.confirmTitle")}
          description={
            <span data-testid="suspend-all-count">
              {t(countKey(ids.length), { count: ids.length, ids: ids.join(", ") })}
            </span>
          }
          submitLabel={t("suppressions.suspendAll.confirm")}
          pending={confirm.isPending}
          canSubmit={ids.length > 0}
          onSubmit={() => confirm.mutate()}
          onClose={() => {
            confirm.reset();
            setDry(null);
          }}
        >
          {confirm.isError ? <CallError error={confirm.error} /> : null}
        </Dialog>
      )}
    </Window>
  );
}
