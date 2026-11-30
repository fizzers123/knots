import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { definitionsQueryOptions } from "../connectors/api";
import { Notebook as Cells } from "../flows/Notebook";
import { useLocale, useT, type Translate } from "../i18n";
import { bronzeStatsQueryOptions, statsWindow } from "../layers/api";
import { Button, DataTable, Severity, Warning, Window } from "../ui";
import {
  kernelQueryOptions,
  type ActEntry,
  type Notebook,
  type NotebookMeta,
  type NotebookVersion,
  type NotebookVersionDetail,
} from "./api";
import styles from "./Capabilities.module.css";
import { parseRequests, type DeclaredRequest } from "./requests";
import { ResumeDialog, StopDialog } from "./dialogs";
import { count, mebibytes, span, utcTime, shortSha } from "./format";
import { ErrorNotice, Loading, type CapabilityAccess } from "./parts";
import type { CapabilityName } from "./paths";
import { notebookTestPath } from "./paths";

/**
 * The windows of a notebook page (mockup screen 7): its declared requests as a structural
 * table, the cells read only with outputs cleared, the tests, the kernel in counts, the
 * sealed Bronze of an intake notebook, the source's stop, and an Act notebook's kind.
 * Everything from the API is shown as text; markdown cells go through `flows/Notebook`
 * (the server's sanitized HTML, sanitized again).
 *
 * A JSON value of a declaration, as one line of text (never markup).
 */
export function describeJson(value: unknown, max = 160): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  let text: string;
  try {
    text = JSON.stringify(value);
  } catch {
    return "";
  }
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** "/alerts?since={{ cursor.since }}&top={{ page.size }}": the template, never rendered. */
export function requestTemplate(request: DeclaredRequest): string {
  const query = Object.entries(request.query ?? {})
    .map(([name, value]) => `${name}=${value}`)
    .join("&");
  return query === "" ? request.path : `${request.path}?${query}`;
}

function pagingOf(request: DeclaredRequest): string {
  const paging = request.rest["paging"];
  if (typeof paging !== "object" || paging === null || Array.isArray(paging)) return "—";
  const strategy = (paging as Record<string, unknown>)["strategy"];
  return typeof strategy === "string" ? strategy : describeJson(paging, 80);
}

function envelopeOf(request: DeclaredRequest): string {
  const response = request.rest["response"];
  if (typeof response !== "object" || response === null || Array.isArray(response)) return "—";
  const fields = response as Record<string, unknown>;
  const envelope = fields["envelope"] ?? fields["items"] ?? fields["model"];
  return envelope === undefined ? describeJson(response, 80) : describeJson(envelope, 80);
}

export function RequestsWindow({ meta }: { meta: NotebookMeta }) {
  const t = useT();
  const parsed = parseRequests(meta.requests);
  const requests = [...parsed.requests.entries()];
  const queryKinds = meta.queryKinds ?? [];
  if (requests.length === 0) return null;
  return (
    <Window
      id="notebook.requests"
      title={t("capabilities.requests.title")}
      icon="list"
      note={t("capabilities.requests.note")}
    >
      <DataTable label={t("capabilities.requests.caption")} stack>
        <thead>
          <tr>
            <th scope="col">{t("capabilities.requests.name")}</th>
            <th scope="col">{t("capabilities.requests.method")}</th>
            <th scope="col">{t("capabilities.requests.path")}</th>
            <th scope="col">{t("capabilities.requests.effect")}</th>
            <th scope="col">{t("capabilities.requests.paging")}</th>
            <th scope="col">{t("capabilities.requests.envelope")}</th>
          </tr>
        </thead>
        <tbody>
          {requests.map(([name, request]) => (
            <tr key={name}>
              <td data-label={t("capabilities.requests.name")} className={styles.mono}>
                <strong>{name}</strong>
              </td>
              <td data-label={t("capabilities.requests.method")} className={styles.mono}>
                {request.method}
              </td>
              <td data-label={t("capabilities.requests.path")} className={styles.mono}>
                {requestTemplate(request)}
              </td>
              <td data-label={t("capabilities.requests.effect")}>
                {t(`capabilities.effect.${request.effect}`)}
              </td>
              <td data-label={t("capabilities.requests.paging")} className={styles.small}>
                {pagingOf(request)}
              </td>
              <td data-label={t("capabilities.requests.envelope")} className={styles.small}>
                {envelopeOf(request)}
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      {parsed.invalid > 0 ? (
        <p className={styles.alert}>
          {t("capabilities.requests.invalid", { count: parsed.invalid })}
        </p>
      ) : null}
      {queryKinds.length > 0 ? (
        <p className={styles.small}>
          {t("capabilities.requests.queryKinds", { kinds: queryKinds.join(", ") })}
        </p>
      ) : null}
      <p className={styles.footnote}>
        {meta.kind === "bronze_requests"
          ? t("capabilities.requests.footnoteRequests")
          : meta.kind === "act"
            ? t("capabilities.requests.footnoteAct")
            : t("capabilities.requests.footnote")}
      </p>
    </Window>
  );
}

export function CellsWindow({
  detail,
  label,
}: {
  detail: NotebookVersionDetail;
  /** "PROD v3", "TEST v4", "v5". */
  label: string;
}) {
  const t = useT();
  const cells = detail.notebook.cells;
  return (
    <Window
      id="notebook.cells"
      title={t("capabilities.cells.title")}
      icon="code"
      note={t("capabilities.cells.note", {
        version: label,
        commit:
          detail.version.origin === "baseline"
            ? t("capabilities.version.shippedBaseline")
            : t("capabilities.version.commitOf", { commit: shortSha(detail.version.commitSha) }),
      })}
      initiallyActive
    >
      <div className={styles.cells}>
        <Cells cells={cells} />
      </div>
      <p className={styles.footnote}>{t("capabilities.cells.footnote", { count: cells.length })}</p>
    </Window>
  );
}

export function TestsWindow({ detail }: { detail: NotebookVersionDetail }) {
  const t = useT();
  const report = detail.version.testReport;
  const testPath = notebookTestPath(detail.version.notebookId);
  return (
    <Window id="notebook.tests" title={t("capabilities.tests.title")} icon="rule">
      {report == null ? (
        <p className={styles.muted}>{t("capabilities.tests.none")}</p>
      ) : (
        <p>
          {report.passed ? (
            <span className={styles.ok}>{t("capabilities.tests.passed")}</span>
          ) : (
            <Warning>{t("capabilities.tests.failed")}</Warning>
          )}{" "}
          {t("capabilities.tests.summary", {
            run: report.testsRun ?? 0,
            failed: report.testsFailed ?? 0,
            coverage: report.coveragePercent ?? 0,
          })}
        </p>
      )}
      <p className={`${styles.mono} ${styles.small}`}>{testPath}</p>
      {detail.testSource === undefined || detail.testSource === "" ? null : (
        <pre className={styles.pre}>
          <code>{detail.testSource}</code>
        </pre>
      )}
    </Window>
  );
}

/**
 * The kernel in counts. The API's kernel answer has no counters of the host yet (only the
 * lease): a running kernel with no tick, no last tick and no memory figure has simply not
 * reported them.
 */
export function KernelWindow({ capability, stem }: { capability: CapabilityName; stem: string }) {
  const t = useT();
  const locale = useLocale();
  const kernel = useQuery({ ...kernelQueryOptions(capability, stem), retry: false });
  const now = new Date();
  const countersNotReportedYet =
    kernel.data !== undefined &&
    (kernel.data.ticks ?? 0) === 0 &&
    kernel.data.lastTickSeconds == null &&
    kernel.data.rssBytes == null;
  return (
    <Window
      id="notebook.kernel"
      title={t("capabilities.kernel.title")}
      icon="steps"
      note={
        kernel.data?.version == null
          ? t("capabilities.kernel.noteCounts")
          : t("capabilities.kernel.note", { version: kernel.data.version })
      }
    >
      {kernel.isPending ? <Loading /> : null}
      {kernel.isError ? <ErrorNotice error={kernel.error} /> : null}
      {kernel.data === undefined ? null : (
        <dl className={styles.facts}>
          <dt>{t("capabilities.kernel.state")}</dt>
          <dd>{t(`capabilities.kernelState.${kernel.data.state}`)}</dd>
          <dt>{t("capabilities.kernel.since")}</dt>
          <dd className={styles.mono}>
            {kernel.data.runningSince == null
              ? t("capabilities.none")
              : utcTime(kernel.data.runningSince, locale, now)}
          </dd>
          <dt>{t("capabilities.kernel.ticks")}</dt>
          <dd className={styles.mono}>
            {countersNotReportedYet
              ? t("capabilities.kernel.notReported")
              : count(kernel.data.ticks ?? 0, locale)}
            {kernel.data.intervalSeconds == null
              ? null
              : ` · ${t("capabilities.kernel.every", { every: span(kernel.data.intervalSeconds, t) })}`}
          </dd>
          <dt>{t("capabilities.kernel.missed")}</dt>
          <dd className={styles.mono}>
            {countersNotReportedYet
              ? t("capabilities.kernel.notReported")
              : t("capabilities.kernel.missedValue", {
                  missed: kernel.data.missedTicks ?? 0,
                  limit: kernel.data.missedTicksLimit ?? 2,
                })}
          </dd>
          <dt>{t("capabilities.kernel.lastTick")}</dt>
          <dd className={styles.mono}>
            {kernel.data.lastTickSeconds == null
              ? t("capabilities.kernel.notReported")
              : t("capabilities.kernel.lastTickValue", {
                  seconds: kernel.data.lastTickSeconds.toFixed(2),
                  timeout: kernel.data.tickTimeoutSeconds,
                })}
          </dd>
          <dt>{t("capabilities.kernel.memory")}</dt>
          <dd className={styles.mono}>
            {kernel.data.rssBytes == null
              ? t("capabilities.kernel.memoryLimit", {
                  limit: mebibytes(kernel.data.memoryLimitBytes, locale),
                })
              : t("capabilities.kernel.memoryValue", {
                  used: mebibytes(kernel.data.rssBytes, locale),
                  limit: mebibytes(kernel.data.memoryLimitBytes, locale),
                })}
          </dd>
          <dt>{t("capabilities.kernel.restarts")}</dt>
          <dd className={styles.mono}>
            {kernel.data.restartsLastDay ?? 0}
            {kernel.data.lastRestartReason == null
              ? null
              : ` (${t(`capabilities.restart.${kernel.data.lastRestartReason}`)})`}
          </dd>
          {kernel.data.queueLimit == null ? null : (
            <>
              <dt>{t("capabilities.kernel.queue")}</dt>
              <dd className={styles.mono}>
                {t("capabilities.kernel.queueValue", {
                  depth: kernel.data.queueDepth ?? 0,
                  limit: kernel.data.queueLimit,
                })}
              </dd>
              <dt>{t("capabilities.kernel.idle")}</dt>
              <dd>
                {t("capabilities.kernel.idleValue", { minutes: kernel.data.idleStopMinutes ?? 15 })}
              </dd>
            </>
          )}
          <dt>{t("capabilities.kernel.cursor")}</dt>
          <dd>{t("capabilities.kernel.cursorValue")}</dd>
          <dt>{t("capabilities.kernel.sandbox")}</dt>
          <dd>
            {kernel.data.confinement
              .map((item) => t(`capabilities.confinement.${item}`))
              .join(", ")}
          </dd>
        </dl>
      )}
    </Window>
  );
}

/** Bronze of an intake notebook's source over the last 7 days, with the items awaiting an outcome. */
export function BronzeWindow({ sourceId }: { sourceId: string }) {
  const t = useT();
  const locale = useLocale();
  const [window] = useState(() => statsWindow(new Date()));
  const stats = useQuery({ ...bronzeStatsQueryOptions(window), retry: false });
  const days = (stats.data?.days ?? []).filter((day) => day.sourceId === sourceId);
  const total = (pick: (day: (typeof days)[number]) => number | undefined) =>
    days.reduce((sum, day) => sum + (pick(day) ?? 0), 0);
  return (
    <Window
      id="notebook.bronze"
      title={t("capabilities.sealed.title")}
      icon="seal"
      note={t("capabilities.sealed.note")}
    >
      {stats.isPending ? <Loading /> : null}
      {stats.isError ? <ErrorNotice error={stats.error} /> : null}
      {stats.data === undefined ? null : (
        <dl className={styles.facts}>
          <dt>{t("capabilities.sealed.items")}</dt>
          <dd className={styles.mono}>
            {count(
              total((d) => d.items),
              locale,
            )}
          </dd>
          <dt>{t("capabilities.sealed.emitted")}</dt>
          <dd className={styles.mono}>
            {count(
              total((d) => d.emitted),
              locale,
            )}
          </dd>
          <dt>{t("capabilities.sealed.rejected")}</dt>
          <dd className={styles.mono}>
            {count(
              total((d) => d.rejected),
              locale,
            )}
          </dd>
          <dt>{t("capabilities.sealed.awaiting")}</dt>
          <dd className={styles.mono}>
            {count(
              total((d) => d.awaitingOutcome),
              locale,
            )}
          </dd>
          <dt>{t("capabilities.sealed.dropped")}</dt>
          <dd className={styles.mono}>
            {count(
              total((d) => d.droppedBudget),
              locale,
            )}
          </dd>
        </dl>
      )}
      <p className={styles.footnote}>{t("capabilities.sealed.canary")}</p>
    </Window>
  );
}

export function SourceWindow({
  capability,
  notebook,
  access,
  userId,
}: {
  capability: CapabilityName;
  notebook: Notebook;
  access: CapabilityAccess;
  userId: string;
}) {
  const t = useT();
  const locale = useLocale();
  const sourceId = notebook.sourceId;
  const definitions = useQuery({ ...definitionsQueryOptions, enabled: sourceId != null });
  const [dialog, setDialog] = useState<"stop" | "resume" | null>(null);
  if (sourceId == null) return null;
  const stop = definitions.data?.find((d) => d.connectorId === sourceId)?.stopped ?? undefined;
  const stopped = notebook.stopped === true || stop != null;
  return (
    <Window id="notebook.source" title={t("capabilities.source.title")} icon="plug">
      {stopped ? (
        <p className={styles.alert} role="status">
          {t("capabilities.source.stopped", { source: sourceId })}
          {stop == null
            ? null
            : ` ${t("capabilities.source.stoppedBy", {
                user: stop.stoppedBy,
                time: utcTime(stop.stoppedAt, locale, new Date()),
              })}`}
        </p>
      ) : (
        <p>{t("capabilities.source.running", { source: sourceId })}</p>
      )}
      <p className={styles.small}>{t("capabilities.source.intro")}</p>
      {access.stop ? (
        <div className={styles.toolbar}>
          {stopped ? (
            <Button
              disabled={stop == null || stop.stoppedBy === userId}
              onClick={() => setDialog("resume")}
            >
              {t("capabilities.source.resume")}
            </Button>
          ) : (
            <Button onClick={() => setDialog("stop")}>{t("capabilities.source.stop")}</Button>
          )}
          {stopped && stop?.stoppedBy === userId ? (
            <span className={styles.small}>{t("capabilities.source.otherResumes")}</span>
          ) : null}
        </div>
      ) : null}
      {dialog === "stop" ? (
        <StopDialog capability={capability} sourceId={sourceId} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "resume" && stop != null ? (
        <ResumeDialog
          capability={capability}
          sourceId={sourceId}
          activationId={stop.activationId}
          onClose={() => setDialog(null)}
        />
      ) : null}
    </Window>
  );
}

const RISK_LEVEL = { low: "low", medium: "medium", high: "high", critical: "critical" } as const;

export function ActKindWindow({ entry }: { entry: ActEntry }) {
  const t = useT();
  return (
    <Window
      id="notebook.act-kind"
      title={t("capabilities.actKind.title")}
      icon="steps"
      note={t("capabilities.act.note")}
    >
      <dl className={styles.facts}>
        <dt>{t("capabilities.act.kind")}</dt>
        <dd className={styles.mono}>{entry.actionId}</dd>
        <dt>{t("capabilities.act.risk")}</dt>
        <dd>
          <Severity
            level={RISK_LEVEL[entry.riskClass]}
            label={t(`capabilities.risk.${entry.riskClass}`)}
          />
        </dd>
        <dt>{t("capabilities.act.dryRun")}</dt>
        <dd>
          {(entry.dryRunModes ?? []).length === 0
            ? t("capabilities.act.noDryRun")
            : (entry.dryRunModes ?? []).map((mode) => t(`capabilities.dryRun.${mode}`)).join(", ")}
        </dd>
        <dt>{t("capabilities.act.blastRadius")}</dt>
        <dd>
          {entry.blastRadiusCeiling == null
            ? t("capabilities.act.noCeiling")
            : t("capabilities.act.ceiling", { count: entry.blastRadiusCeiling })}
        </dd>
        <dt>{t("capabilities.act.timeoutLabel")}</dt>
        <dd>
          {entry.timeoutSeconds == null ? t("capabilities.none") : span(entry.timeoutSeconds, t)}
        </dd>
      </dl>
      <p className={styles.footnote}>{t("capabilities.act.footnote")}</p>
    </Window>
  );
}

/** "PROD v3", "TEST v4" or "v5" for a version. */
export function versionLabel(t: Translate, version: NotebookVersion): string {
  if (version.environment === "PROD")
    return t("capabilities.version.prod", { version: version.version });
  if (version.environment === "TEST")
    return t("capabilities.version.test", { version: version.version });
  return t("capabilities.version.other", { version: version.version });
}
