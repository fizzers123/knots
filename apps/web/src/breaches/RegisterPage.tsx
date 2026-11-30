import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { useDispensationReason } from "../compliance";
import { DateTime, TicketRef } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { mono } from "../styles/classes";
import { isMasked } from "../ticket/masked";
import { Chip, DataTable, PageHeader, Window, Button } from "../ui";
import {
  regimesQueryOptions,
  registerQueryOptions,
  useExportRegister,
  vocabulariesQueryOptions,
  type RegisterEntry,
} from "./api";
import styles from "./Breaches.module.css";
import {
  isReported,
  NO_FILTERS,
  periodReversed,
  registerParams,
  type RegisterFilters,
} from "./model";
import { PlainText, Refusal } from "./parts";

const RATINGS = ["unlikely", "risk", "high"] as const;
const STATES = ["new", "assessing", "signed_off", "notifying", "closed"] as const;

function save(text: string, mediaType: string, name: string): void {
  if (typeof URL.createObjectURL !== "function") return;
  const url = URL.createObjectURL(new Blob([text], { type: mediaType }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
}

/**
 * The breach register (AN-014, ADR 0028 PD4): every breach, reported or not, for the DPO
 * teams (their own controller's breaches) and internal audit (every breach, CID masked).
 * Every filter is the API's (AN-060): controller, state, regime decided as applying,
 * deadlines overdue (open past due: the action list) or late (also met late: the audit
 * list), rating, reported, and the days of awareness (UTC). The page reads one page at a
 * time ("Show more" follows the cursor); every page is validated with the generated zod
 * schema. The export is the API's file (JSON lines or CSV), saved in the browser; the page
 * shows its SHA-256, the hash the API's audit record holds for the same file. A legal
 * deadline met by a submission that a correction of awareness made late shows "reason
 * missing" until the DPO team gives the reasons (AN-081).
 */
export function RegisterPage() {
  const t = useT();
  const [filters, setFilters] = useState<RegisterFilters>(NO_FILTERS);
  const vocabularies = useQuery(vocabulariesQueryOptions);
  const regimes = useQuery(regimesQueryOptions);
  const reversed = periodReversed(filters);
  const register = useInfiniteQuery({
    ...registerQueryOptions(registerParams(filters)),
    enabled: !reversed,
  });
  const entries = register.data?.pages.flatMap((p) => p.items) ?? [];
  const hidden = register.error instanceof ApiError && register.error.status === 404;
  const title = t("breaches.register.title");
  const controllerName = (id: string) =>
    vocabularies.data?.controllers.find((c) => c.id === id)?.name ?? id;
  const set = (change: Partial<RegisterFilters>) => setFilters({ ...filters, ...change });
  const controllerId = filters.controllerId === "" ? undefined : filters.controllerId;

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("breaches.register.crumb") }, { label: title }]}
        title={title}
        description={<p>{t("breaches.register.intro")}</p>}
      >
        <p className={shared.notice}>{t("breaches.disclaimer")}</p>
      </PageHeader>
      {hidden ? (
        <p role="alert">{t("breaches.register.forbidden")}</p>
      ) : (
        <>
          <Window id="breaches.register-filters" title={t("breaches.register.filters")} icon="list">
            <div className={styles.filters}>
              <label>
                <span className={shared.label}>{t("breaches.field.controller")}</span>
                <select
                  className={shared.select}
                  value={filters.controllerId}
                  onChange={(e) => set({ controllerId: e.target.value })}
                >
                  <option value="">{t("breaches.register.all")}</option>
                  {(vocabularies.data?.controllers ?? []).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.field.state")}</span>
                <select
                  className={shared.select}
                  value={filters.state}
                  onChange={(e) => set({ state: e.target.value })}
                >
                  <option value="">{t("breaches.register.all")}</option>
                  {STATES.map((s) => (
                    <option key={s} value={s}>
                      {t(`breaches.state.${s}`)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.register.regime")}</span>
                <select
                  className={shared.select}
                  value={filters.regimeId}
                  onChange={(e) => set({ regimeId: e.target.value })}
                >
                  <option value="">{t("breaches.register.all")}</option>
                  {(regimes.data ?? []).map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.register.deadlines")}</span>
                <select
                  className={shared.select}
                  value={filters.deadline}
                  onChange={(e) =>
                    set({
                      deadline:
                        e.target.value === "overdue"
                          ? "overdue"
                          : e.target.value === "late"
                            ? "late"
                            : "",
                    })
                  }
                >
                  <option value="">{t("breaches.register.all")}</option>
                  <option value="overdue">{t("breaches.register.overdue")}</option>
                  <option value="late">{t("breaches.register.lateFilter")}</option>
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.field.riskRating")}</span>
                <select
                  className={shared.select}
                  value={filters.rating}
                  onChange={(e) => set({ rating: e.target.value })}
                >
                  <option value="">{t("breaches.register.all")}</option>
                  {RATINGS.map((r) => (
                    <option key={r} value={r}>
                      {t(`breaches.rating.${r}`)}
                    </option>
                  ))}
                  <option value="none">{t("breaches.register.notRated")}</option>
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.register.reported")}</span>
                <select
                  className={shared.select}
                  value={filters.reported}
                  onChange={(e) =>
                    set({
                      reported:
                        e.target.value === "yes" ? "yes" : e.target.value === "no" ? "no" : "",
                    })
                  }
                >
                  <option value="">{t("breaches.register.all")}</option>
                  <option value="yes">{t("breaches.register.reportedYes")}</option>
                  <option value="no">{t("breaches.register.reportedNo")}</option>
                </select>
              </label>
              <label>
                <span className={shared.label}>{t("breaches.register.awareFrom")}</span>
                <input
                  className={shared.input}
                  type="date"
                  value={filters.from}
                  onChange={(e) => set({ from: e.target.value })}
                />
              </label>
              <label>
                <span className={shared.label}>{t("breaches.register.awareTo")}</span>
                <input
                  className={shared.input}
                  type="date"
                  value={filters.to}
                  onChange={(e) => set({ to: e.target.value })}
                />
              </label>
            </div>
            {reversed ? (
              <p role="alert" className={shared.fieldError}>
                {t("breaches.register.periodReversed")}
              </p>
            ) : null}
          </Window>
          <Window
            id="breaches.register"
            title={t("breaches.register.window")}
            icon="list"
            note={t("breaches.register.shown", { shown: entries.length })}
            initiallyActive
          >
            {register.isPending && !reversed ? (
              <p role="status" className={shared.muted}>
                {t("common.loading")}
              </p>
            ) : null}
            {register.isError ? <Refusal error={register.error} /> : null}
            {register.data !== undefined && entries.length === 0 ? (
              <p>{t("breaches.register.empty")}</p>
            ) : null}
            {entries.length > 0 ? (
              <RegisterTable entries={entries} controllerName={controllerName} />
            ) : null}
            {register.hasNextPage ? (
              <div className={shared.actions}>
                <Button
                  disabled={register.isFetchingNextPage}
                  onClick={() => void register.fetchNextPage()}
                >
                  {register.isFetchingNextPage ? t("common.loading") : t("breaches.register.more")}
                </Button>
              </div>
            ) : null}
          </Window>
          <ExportWindow controllerId={controllerId} />
        </>
      )}
    </div>
  );
}

/**
 * The register's rows. A data-subject clock that needs no notice is never late and never
 * hidden (AN-059): it shows in its own list beside the late deadlines.
 */
function RegisterTable({
  entries,
  controllerName,
}: {
  entries: readonly RegisterEntry[];
  controllerName: (id: string) => string;
}) {
  const t = useT();
  const reason = useDispensationReason();
  const head = {
    breach: t("breaches.register.breach"),
    controller: t("breaches.field.controller"),
    state: t("breaches.field.state"),
    aware: t("breaches.register.aware"),
    rating: t("breaches.field.riskRating"),
    reported: t("breaches.register.reported"),
    documentation: t("breaches.register.documentation"),
    late: t("breaches.register.late"),
  };
  return (
    <DataTable label={t("breaches.register.caption")} stack>
      <thead>
        <tr>
          <th scope="col">{head.breach}</th>
          <th scope="col">{head.controller}</th>
          <th scope="col">{head.state}</th>
          <th scope="col">{head.aware}</th>
          <th scope="col">{head.rating}</th>
          <th scope="col">{head.reported}</th>
          <th scope="col">{head.documentation}</th>
          <th scope="col">{head.late}</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry) => {
          const late = (entry.obligations ?? []).flatMap((o) =>
            (o.deadlines ?? [])
              .filter((d) => d.late === true)
              .map((d) => ({ regimeId: o.regimeId, d })),
          );
          const notRequired = (entry.obligations ?? []).flatMap((o) =>
            (o.deadlines ?? []).flatMap((d) =>
              d.notRequired == null ? [] : [{ regimeId: o.regimeId, d, why: d.notRequired }],
            ),
          );
          return (
            <tr key={entry.ticketId} data-breach={entry.ticketId}>
              <th scope="row">
                <TicketRef ticketId={entry.ticketId} />
                <br />
                <PlainText value={entry.title} masked={isMasked(entry, "title")} />
              </th>
              <td data-label={head.controller}>{controllerName(entry.controllerId)}</td>
              <td data-label={head.state}>{t(`breaches.state.${entry.state}`)}</td>
              <td data-label={head.aware}>
                <DateTime iso={entry.discoveredAt} />
              </td>
              <td data-label={head.rating}>
                {entry.riskRating == null
                  ? t("breaches.register.notRated")
                  : t(`breaches.rating.${entry.riskRating}`)}
              </td>
              <td data-label={head.reported}>
                {isReported(entry)
                  ? t("breaches.register.reportedYes")
                  : t("breaches.register.reportedNo")}
              </td>
              <td data-label={head.documentation}>
                {entry.documentationComplete ? (
                  <Chip tone="success">{t("breaches.register.complete")}</Chip>
                ) : (
                  <>
                    <Chip tone="warning">{t("breaches.register.incomplete")}</Chip>{" "}
                    {(entry.missingParts ?? []).map((p) => t(`breaches.part.${p}`)).join(", ")}
                  </>
                )}
              </td>
              <td data-label={head.late}>
                {late.length === 0
                  ? t("breaches.none")
                  : late.map(({ regimeId, d }) => (
                      <span key={`${regimeId}:${d.ruleId}`}>
                        {regimeId}: {d.ruleId} (
                        {t(
                          d.kind === "target" ? "breaches.kind.target" : "breaches.kind.statutory",
                        )}
                        )
                        {d.delayReason == null ? null : (
                          <>
                            {" "}
                            ·{" "}
                            <PlainText
                              value={d.delayReason}
                              masked={isMasked(entry, "obligations.deadlines.delayReason")}
                            />
                          </>
                        )}
                        {d.delayReasonMissing === true ? (
                          <>
                            {" "}
                            <span data-testid="register-reason-missing">
                              <Chip tone="danger">{t("breaches.register.reasonMissing")}</Chip>
                            </span>
                          </>
                        ) : null}
                        <br />
                      </span>
                    ))}
                {notRequired.map(({ regimeId, d, why }) => (
                  <span key={`${regimeId}:${d.ruleId}:nr`} data-testid="register-not-required">
                    {regimeId}: {d.ruleId} · {t("compliance.notRequired.label")} · {reason(why)}
                    <br />
                  </span>
                ))}
              </td>
            </tr>
          );
        })}
      </tbody>
    </DataTable>
  );
}

function ExportWindow({ controllerId }: { controllerId: string | undefined }) {
  const t = useT();
  const [format, setFormat] = useState<"jsonl" | "csv">("jsonl");
  const exported = useExportRegister();
  const run = () => {
    exported.mutate(
      { format, controllerId },
      {
        onSuccess: (file) =>
          save(
            file.text,
            file.mediaType,
            `breach-register${controllerId === undefined ? "" : `-${controllerId}`}.${format}`,
          ),
      },
    );
  };
  return (
    <Window id="breaches.register-export" title={t("breaches.export.title")} icon="seal">
      <p className={shared.muted}>{t("breaches.export.intro")}</p>
      <div className={shared.actions}>
        <label>
          <span className={shared.label}>{t("breaches.export.format")}</span>
          <select
            className={shared.select}
            value={format}
            onChange={(e) => setFormat(e.target.value === "csv" ? "csv" : "jsonl")}
          >
            <option value="jsonl">{t("breaches.export.jsonl")}</option>
            <option value="csv">{t("breaches.export.csv")}</option>
          </select>
        </label>
        <Button variant="primary" disabled={exported.isPending} onClick={run}>
          {exported.isPending ? t("breaches.export.running") : t("breaches.export.run")}
        </Button>
      </div>
      {exported.isError ? <Refusal error={exported.error} /> : null}
      {exported.data !== undefined ? (
        <p role="status" data-testid="export-hash">
          {t("breaches.export.done")} <span className={mono}>{exported.data.sha256}</span>
        </p>
      ) : null}
    </Window>
  );
}
