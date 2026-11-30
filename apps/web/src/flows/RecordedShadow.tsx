import { useId, useState } from "react";

import { useT } from "../i18n";
import type { Flow, FlowVersion } from "./api";
import { Dialog } from "./Dialog";
import styles from "./Flows.module.css";
import css from "./Layers.module.css";
import { layerFlowErrorKey, useStartRecordedShadowRun } from "./reprocessApi";
import { WindowFields } from "./WindowFields";
import { apiWindow, defaultWindow, MAX_RECORDED_DAYS, windowProblem } from "./window";

/** `DEFAULT_SHADOW_BATCHES` and `MAX_SHADOW_BATCHES` in vibesoar_contracts.content_tests. */
export const DEFAULT_BATCHES = 3;
export const MAX_BATCHES = 50;

const RULES = { backDays: MAX_RECORDED_DAYS, maxDays: MAX_RECORDED_DAYS };

function batchCount(value: string): number | undefined {
  if (!/^[0-9]{1,2}$/.test(value)) return undefined;
  const count = Number(value);
  return count >= 1 && count <= MAX_BATCHES ? count : undefined;
}

/**
 * Only for a Silver flow: Bronze holds the batches a source's flow reads. The recorded
 * window (LY-021, LAYERS L8) runs the shadow over Bronze batches already recorded for the
 * flow's source, instead of waiting for the next live polls: at most 7 days long, within the
 * last 7 days, at most 50 batches. Everything else of a shadow run is unchanged: the
 * sandbox, PROD's parameters, PROD as the reference, counts and field names only, output
 * dropped.
 */
export function offersRecordedShadow(flow: Flow): boolean {
  return flow.layer === "silver" && flow.sourceId != null;
}

export function RecordedShadowButton({
  flow,
  version,
  disabled,
}: {
  flow: Flow;
  version: FlowVersion;
  disabled: boolean;
}) {
  const t = useT();
  const batchesId = useId();
  const start = useStartRecordedShadowRun();
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [batches, setBatches] = useState(String(DEFAULT_BATCHES));
  const problem = windowProblem(from, to, new Date(), RULES);
  const count = batchCount(batches);
  const show = () => {
    const window = defaultWindow(new Date());
    setFrom(window.from);
    setTo(window.to);
    setBatches(String(DEFAULT_BATCHES));
    setOpen(true);
  };
  const close = () => {
    setOpen(false);
    start.reset();
  };
  return (
    <>
      <button type="button" className={styles.button} disabled={disabled} onClick={show}>
        {t("flows.recorded.action")}
      </button>
      {open ? (
        <Dialog
          title={t("flows.recorded.title", { name: flow.name, version: version.version })}
          description={
            <p>
              {t("flows.recorded.body", { prod: flow.prodVersion ?? 0, days: MAX_RECORDED_DAYS })}
            </p>
          }
          submitLabel={t("flows.recorded.submit")}
          pending={start.isPending}
          canSubmit={problem === undefined && count !== undefined}
          onClose={close}
          onSubmit={() => {
            const now = new Date();
            if (count === undefined || windowProblem(from, to, now, RULES) !== undefined) return;
            start.mutate(
              {
                flowId: flow.id,
                version: version.version,
                commitSha: version.commitSha,
                batches: count,
                window: apiWindow(from, to, now),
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
            rule={t("flows.recorded.windowRule", { days: MAX_RECORDED_DAYS })}
            problem={problem}
            problemParams={{ count: MAX_RECORDED_DAYS }}
          />
          <div className={styles.field}>
            <label htmlFor={batchesId} className={styles.label}>
              {t("flows.recorded.batches")}
            </label>
            <input
              id={batchesId}
              type="number"
              inputMode="numeric"
              min={1}
              max={MAX_BATCHES}
              className={css.input}
              value={batches}
              aria-invalid={count === undefined}
              onChange={(event) => setBatches(event.target.value)}
            />
            {count === undefined ? (
              <p className={styles.warningText}>
                {t("flows.recorded.batchesProblem", { max: MAX_BATCHES })}
              </p>
            ) : null}
          </div>
          {start.isError ? (
            <div className={styles.alert} role="alert">
              <p>{t(layerFlowErrorKey(start.error))}</p>
            </div>
          ) : null}
        </Dialog>
      ) : null}
    </>
  );
}
