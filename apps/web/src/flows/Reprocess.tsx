import { useQuery } from "@tanstack/react-query";
import { ReprocessReason } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import { mayDecideReprocess, mayRequestReprocess } from "../layers/access";
import { layerStatusQueryOptions } from "../layers/api";
import { JustificationField, justificationAccepted } from "../layers/JustificationField";
import type { Flow } from "./api";
import { Dialog, NoteField } from "./Dialog";
import styles from "./Flows.module.css";
import css from "./Layers.module.css";
import { Loading } from "./parts";
import {
  layerFlowErrorKey,
  reprocessRunsQueryOptions,
  useDecideReprocess,
  useRequestReprocess,
  type Decision,
  type ReprocessRun,
} from "./reprocessApi";
import { WindowFields } from "./WindowFields";
import { apiWindow, defaultWindow, MAX_RETENTION_DAYS, windowProblem } from "./window";

const NOTE_MAX = 2000;
const REASONS = Object.values(ReprocessReason);
const DEFAULT_RETENTION_DAYS = 14;

const STATUS_CLASS: Readonly<Record<ReprocessRun["status"], string | undefined>> = {
  requested: styles.badgeWarning,
  approved: styles.badgeInfo,
  running: styles.badgeInfo,
  finished: styles.badgeSuccess,
  rejected: styles.badgeNeutral,
  failed: styles.badgeDanger,
};

function Notice({ error }: { error: unknown }) {
  const t = useT();
  return (
    <div className={styles.alert} role="alert">
      <p>{t(layerFlowErrorKey(error))}</p>
    </div>
  );
}

function RequestControl({ flow }: { flow: Flow }) {
  const t = useT();
  const selectId = useId();
  const request = useRequestReprocess();
  const status = useQuery(layerStatusQueryOptions);
  const retention = Math.min(
    status.data?.retention.unlinkedDays ?? DEFAULT_RETENTION_DAYS,
    MAX_RETENTION_DAYS,
  );
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [reason, setReason] = useState<ReprocessRun["reasonCode"]>(
    ReprocessReason.vendor_schema_change,
  );
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const prod = flow.prodVersion;
  const show = () => {
    const window = defaultWindow(new Date());
    setFrom(window.from);
    setTo(window.to);
    setOpen(true);
  };
  const close = () => {
    setOpen(false);
    setJustification("");
    setNote("");
    request.reset();
  };
  const rules = { backDays: retention, maxDays: retention };
  const problem = windowProblem(from, to, new Date(), rules);
  const canSubmit = prod != null && problem === undefined && justificationAccepted(justification);
  return (
    <>
      <button type="button" className={styles.button} disabled={prod == null} onClick={show}>
        {t("flows.reprocess.action")}
      </button>
      {prod == null ? <p className={styles.muted}>{t("flows.reprocess.noProd")}</p> : null}
      {request.isSuccess && !open ? (
        <p role="status" className={styles.successText}>
          {t("flows.reprocess.requested")}
        </p>
      ) : null}
      {open && prod != null ? (
        <Dialog
          title={t("flows.reprocess.title", { name: flow.name })}
          description={<p>{t("flows.reprocess.body", { version: prod, days: retention })}</p>}
          submitLabel={t("flows.reprocess.submit")}
          pending={request.isPending}
          canSubmit={canSubmit}
          onClose={close}
          onSubmit={() => {
            const now = new Date();
            if (windowProblem(from, to, now, rules) !== undefined) return;
            const trimmedNote = note.trim();
            request.mutate(
              {
                flowId: flow.id,
                body: {
                  window: apiWindow(from, to, now),
                  reasonCode: reason,
                  justification: justification.trim(),
                  flowVersion: prod,
                  ...(trimmedNote === "" ? {} : { note: trimmedNote }),
                },
              },
              { onSuccess: () => setOpen(false) },
            );
          }}
        >
          <WindowFields
            from={from}
            to={to}
            onFrom={setFrom}
            onTo={setTo}
            rule={t("flows.reprocess.windowRule", { days: retention })}
            problem={problem}
            problemParams={{ count: retention }}
          />
          <div className={styles.field}>
            <label htmlFor={selectId} className={styles.label}>
              {t("flows.reprocess.reason")}
            </label>
            <select
              id={selectId}
              className={styles.select}
              value={reason}
              onChange={(event) => {
                const chosen = REASONS.find((code) => code === event.target.value);
                if (chosen !== undefined) setReason(chosen);
              }}
            >
              {REASONS.map((code) => (
                <option key={code} value={code}>
                  {t(`flows.reprocess.reason.${code}`)}
                </option>
              ))}
            </select>
          </div>
          <JustificationField value={justification} onChange={setJustification} />
          <NoteField
            label={t("flows.reprocess.note")}
            value={note}
            required={false}
            maxLength={NOTE_MAX}
            onChange={setNote}
          />
          {request.isError ? <Notice error={request.error} /> : null}
        </Dialog>
      ) : null}
    </>
  );
}

function DecideControl({ flow, run }: { flow: Flow; run: ReprocessRun }) {
  const t = useT();
  const decide = useDecideReprocess(flow.id);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [note, setNote] = useState("");
  const close = () => {
    setDecision(null);
    setNote("");
    decide.reset();
  };
  return (
    <>
      <div className={css.buttons}>
        <button
          type="button"
          className={`${styles.button} ${styles.primary}`}
          aria-label={t("flows.reprocess.approveLabel", { by: run.requestedBy })}
          onClick={() => setDecision("approve")}
        >
          {t("flows.reprocess.approve")}
        </button>
        <button
          type="button"
          className={styles.button}
          aria-label={t("flows.reprocess.rejectLabel", { by: run.requestedBy })}
          onClick={() => setDecision("reject")}
        >
          {t("flows.reprocess.reject")}
        </button>
      </div>
      {decide.isSuccess && decision === null ? (
        <p role="status" className={styles.successText}>
          {t(
            decide.data.status === "rejected"
              ? "flows.reprocess.rejectedDone"
              : "flows.reprocess.approvedDone",
          )}
        </p>
      ) : null}
      {decision === null ? null : (
        <Dialog
          title={t(
            decision === "approve" ? "flows.reprocess.approveTitle" : "flows.reprocess.rejectTitle",
            { name: flow.name },
          )}
          description={
            <>
              <p>
                {t(
                  decision === "approve"
                    ? "flows.reprocess.approveBody"
                    : "flows.reprocess.rejectBody",
                  { version: run.flowVersion, by: run.requestedBy },
                )}
              </p>
              <p>
                {t("flows.reprocess.windowLabel")} <DateTime iso={run.windowFrom} /> –{" "}
                <DateTime iso={run.windowTo} /> · {t(`flows.reprocess.reason.${run.reasonCode}`)}
              </p>
              <p className={css.text}>{run.justification}</p>
            </>
          }
          submitLabel={t(
            decision === "approve" ? "flows.reprocess.approve" : "flows.reprocess.reject",
          )}
          pending={decide.isPending}
          danger={decision === "reject"}
          onClose={close}
          onSubmit={() => {
            const trimmed = note.trim();
            decide.mutate(
              {
                runId: run.id,
                decision,
                body: {
                  flowVersion: run.flowVersion,
                  ...(trimmed === "" ? {} : { note: trimmed }),
                },
              },
              { onSuccess: () => setDecision(null) },
            );
          }}
        >
          <NoteField
            label={t("flows.reprocess.decisionNote")}
            hint={t("flows.audited")}
            value={note}
            required={false}
            maxLength={NOTE_MAX}
            onChange={setNote}
          />
          {decide.isError ? <Notice error={decide.error} /> : null}
        </Dialog>
      )}
    </>
  );
}

function DecisionCell({
  flow,
  run,
  roles,
  userId,
}: {
  flow: Flow;
  run: ReprocessRun;
  roles: readonly string[];
  userId: string;
}) {
  const t = useT();
  if (run.status !== "requested") return null;
  if (!mayDecideReprocess(roles)) {
    return <span className={styles.muted}>{t("flows.reprocess.waitingForLead")}</span>;
  }
  if (run.requestedBy === userId) {
    return <span className={styles.muted}>{t("flows.reprocess.ownRequest")}</span>;
  }
  if (run.flowVersion !== flow.prodVersion) {
    return <span className={styles.muted}>{t("flows.reprocess.prodChanged")}</span>;
  }
  return <DecideControl flow={flow} run={run} />;
}

function Runs({ flow, roles, userId }: { flow: Flow; roles: readonly string[]; userId: string }) {
  const t = useT();
  const runs = useQuery(reprocessRunsQueryOptions(flow.id));
  if (runs.isPending) return <Loading />;
  if (runs.isError) return <Notice error={runs.error} />;
  const items = runs.data.items;
  if (items.length === 0) return <p className={styles.muted}>{t("flows.reprocess.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("flows.reprocess.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("flows.reprocess.requestedCol")}</th>
            <th scope="col">{t("flows.reprocess.windowLabel")}</th>
            <th scope="col">{t("flows.reprocess.why")}</th>
            <th scope="col">{t("flows.reprocess.statusCol")}</th>
            <th scope="col">{t("flows.reprocess.counts")}</th>
            <th scope="col">{t("flows.reprocess.decision")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((run) => (
            <tr key={run.id} data-run={run.id}>
              <th scope="row">
                <DateTime iso={run.requestedAt} />{" "}
                <span className={styles.muted}>
                  {t("flows.version.byWhom", { user: run.requestedBy })}
                </span>
              </th>
              <td>
                <DateTime iso={run.windowFrom} /> – <DateTime iso={run.windowTo} />
                <br />
                <span className={styles.muted}>
                  {t("flows.reprocess.withVersion", { version: run.flowVersion })}
                </span>
              </td>
              <td className={css.text}>
                <p>{t(`flows.reprocess.reason.${run.reasonCode}`)}</p>
                <p className={styles.muted}>{run.justification}</p>
              </td>
              <td>
                <span className={`${styles.badge} ${STATUS_CLASS[run.status] ?? ""}`}>
                  {t(`flows.reprocess.status.${run.status}`)}
                </span>
                {run.decidedBy == null ? null : (
                  <span className={styles.muted}>
                    {" "}
                    {t("flows.version.byWhom", { user: run.decidedBy })}
                  </span>
                )}
                {run.errorSummary == null ? null : (
                  <code className={styles.mono}> {run.errorSummary}</code>
                )}
              </td>
              <td>
                {run.status === "requested" || run.status === "rejected"
                  ? t("flows.none")
                  : t("flows.reprocess.countsValue", {
                      selected: run.itemsSelected ?? 0,
                      stored: run.signalsStored ?? 0,
                      duplicates: run.duplicates ?? 0,
                      again: run.rejectedAgain ?? 0,
                      batches: run.batches ?? 0,
                    })}
              </td>
              <td>
                <DecisionCell flow={flow} run={run} roles={roles} userId={userId} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * The section on a Silver flow's page; nothing for Gold flows (they read no Bronze).
 * Reprocessing (LY-021, LAYERS L9) sends the Bronze items the PROD version rejected through
 * the intake again with the current PROD version, after four-eyes: a platform admin requests
 * it (window within retention, reason, justification); a SOC lead who is not the requester
 * approves or rejects it while PROD still runs the requested version. Everyone with a flows
 * view reads the runs: request, decision and counts, never an item or a value.
 */
export function ReprocessSection({
  flow,
  roles,
  userId,
}: {
  flow: Flow;
  roles: readonly string[];
  userId: string;
}) {
  const t = useT();
  const headingId = useId();
  if (flow.layer !== "silver" || flow.sourceId == null) return null;
  return (
    <section className={styles.panel} aria-labelledby={headingId} id="reprocess">
      <div className={styles.panelHeader}>
        <h2 id={headingId} className={styles.h2}>
          {t("flows.reprocess.sectionTitle")}
        </h2>
        {mayRequestReprocess(roles) ? <RequestControl flow={flow} /> : null}
      </div>
      <p className={styles.muted}>{t("flows.reprocess.intro")}</p>
      <Runs flow={flow} roles={roles} userId={userId} />
    </section>
  );
}
