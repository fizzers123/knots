import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useId, useMemo, type ReactNode } from "react";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { flowQueryOptions, versionContentQueryOptions, type Flow, type FlowVersion } from "./api";
import { diffCells, diffLines, isUnchanged, type CellChange, type DiffLine } from "./diff";
import styles from "./Flows.module.css";
import { ErrorNotice, FlowGate, Loading, ShortSha, VersionLink, VersionStatus } from "./parts";
import { FLOW_ID_RE, flowRoutePaths, type DiffSearch } from "./paths";
import { versionOf, versionsNewestFirst } from "./permissions";
import { PageTitle, useEmbedded } from "../capabilities/embed";

const LINE_PREFIX: Readonly<Record<DiffLine["op"], string>> = { same: " ", add: "+", del: "-" };
const LINE_CLASS: Readonly<Record<DiffLine["op"], string | undefined>> = {
  same: styles.lineSame,
  add: styles.lineAdd,
  del: styles.lineDel,
};

function Lines({ lines }: { lines: readonly DiffLine[] }) {
  const t = useT();
  return (
    <pre className={`${styles.pre} ${styles.diff}`}>
      {lines.map((line, index) => (
        <span key={index} className={LINE_CLASS[line.op]}>
          <span className={visuallyHidden}>{t(`flows.diff.line.${line.op}`)}</span>
          <span aria-hidden="true" className={styles.linePrefix}>
            {LINE_PREFIX[line.op]}
          </span>
          {`${line.text}\n`}
        </span>
      ))}
    </pre>
  );
}

/** Unchanged cells are folded into one line; changes show their lines. */
function CellChanges({ changes }: { changes: readonly CellChange[] }) {
  const t = useT();
  const items: { key: string; node: ReactNode }[] = [];
  let unchanged = 0;
  const flushUnchanged = (key: string) => {
    if (unchanged === 0) return;
    items.push({
      key: `same-${key}`,
      node: <p className={styles.muted}>{t("flows.diff.unchangedCells", { count: unchanged })}</p>,
    });
    unchanged = 0;
  };
  changes.forEach((change, index) => {
    if (change.kind === "same") {
      unchanged += 1;
      return;
    }
    flushUnchanged(String(index));
    if (change.kind === "changed") {
      items.push({
        key: `c-${String(index)}`,
        node: (
          <>
            <p className={styles.cellLabel}>
              {t("flows.diff.changed", {
                type: t(`flows.cellType.${change.cellType}`),
                from: change.from,
                to: change.to,
              })}
            </p>
            <Lines lines={change.lines} />
          </>
        ),
      });
    } else if (change.kind === "added") {
      items.push({
        key: `a-${String(index)}`,
        node: (
          <>
            <p className={styles.cellLabel}>
              {t("flows.diff.added", {
                type: t(`flows.cellType.${change.cell.cellType}`),
                to: change.to,
              })}
            </p>
            <Lines lines={diffLines("", change.cell.source)} />
          </>
        ),
      });
    } else {
      items.push({
        key: `r-${String(index)}`,
        node: (
          <>
            <p className={styles.cellLabel}>
              {t("flows.diff.removed", {
                type: t(`flows.cellType.${change.cell.cellType}`),
                from: change.from,
              })}
            </p>
            <Lines lines={diffLines(change.cell.source, "")} />
          </>
        ),
      });
    }
  });
  flushUnchanged("end");
  return (
    <ol className={styles.cells}>
      {items.map((item) => (
        <li key={item.key} className={styles.cell}>
          {item.node}
        </li>
      ))}
    </ol>
  );
}

function SideFacts({ flow, version, side }: { flow: Flow; version: FlowVersion; side: string }) {
  const t = useT();
  const env =
    version.version === flow.prodVersion
      ? "PROD"
      : version.version === flow.testVersion
        ? "TEST"
        : undefined;
  return (
    <div className={styles.envCard}>
      <p className={styles.cellLabel}>{t(`flows.diff.${side}`)}</p>
      <p>
        <VersionLink flowId={flow.id} version={version.version} />{" "}
        <VersionStatus status={version.status} />{" "}
        {env !== undefined ? <span className={styles.badge}>{t(`flows.env.${env}`)}</span> : null}
      </p>
      <dl className={styles.facts}>
        <dt>{t("flows.version.commit")}</dt>
        <dd>
          <ShortSha sha={version.commitSha} />
        </dd>
        <dt>{t("flows.version.branch")}</dt>
        <dd className={styles.mono}>{version.branch}</dd>
        <dt>{t("flows.version.author")}</dt>
        <dd>{version.author}</dd>
      </dl>
    </div>
  );
}

function DiffBody({ flow, from, to }: { flow: Flow; from: FlowVersion; to: FlowVersion }) {
  const t = useT();
  const notebookId = useId();
  const testId = useId();
  const before = useQuery(versionContentQueryOptions(flow.id, from.version));
  const after = useQuery(versionContentQueryOptions(flow.id, to.version));
  const cells = useMemo(
    () =>
      before.data !== undefined && after.data !== undefined
        ? diffCells(before.data.notebook.cells, after.data.notebook.cells)
        : undefined,
    [before.data, after.data],
  );
  const test = useMemo(
    () =>
      before.data !== undefined && after.data !== undefined
        ? diffLines(before.data.testSource, after.data.testSource)
        : undefined,
    [before.data, after.data],
  );
  if (before.isError) return <ErrorNotice error={before.error} />;
  if (after.isError) return <ErrorNotice error={after.error} />;
  if (cells === undefined || test === undefined) return <Loading />;
  return (
    <>
      <section className={styles.panel} aria-labelledby={notebookId}>
        <h2 id={notebookId} className={styles.h2}>
          {t("flows.notebook.title")}
        </h2>
        <p className={styles.muted}>{t("flows.diff.sourcesOnly")}</p>
        {isUnchanged(cells) ? <p>{t("flows.diff.noChanges")}</p> : <CellChanges changes={cells} />}
      </section>
      <section className={styles.panel} aria-labelledby={testId}>
        <h2 id={testId} className={styles.h2}>
          {t("flows.test.title")}
        </h2>
        {test.every((line) => line.op === "same") ? (
          <p>{t("flows.diff.noChanges")}</p>
        ) : (
          <Lines lines={test} />
        )}
      </section>
    </>
  );
}

/** PROD → TEST when both exist, else the previous version → the newest. */
export function defaultPair(flow: Flow): { from: number | undefined; to: number | undefined } {
  const newest = versionsNewestFirst(flow);
  if (
    flow.prodVersion != null &&
    flow.testVersion != null &&
    flow.prodVersion !== flow.testVersion
  ) {
    return { from: flow.prodVersion, to: flow.testVersion };
  }
  return { from: newest[1]?.version, to: newest[0]?.version };
}

function VersionSelect({
  label,
  value,
  flow,
  onChange,
}: {
  label: string;
  value: number | undefined;
  flow: Flow;
  onChange: (version: number) => void;
}) {
  const t = useT();
  const id = useId();
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {label}
      </label>
      <select
        id={id}
        className={styles.select}
        value={value ?? ""}
        onChange={(event) => onChange(Number(event.target.value))}
      >
        {value === undefined ? <option value="">{t("flows.diff.choose")}</option> : null}
        {versionsNewestFirst(flow).map((version) => (
          <option key={version.version} value={version.version}>
            {t("flows.diff.option", {
              version: version.version,
              sha: version.commitSha.slice(0, 12),
              status: t(`flows.status.${version.status}`),
            })}
          </option>
        ))}
      </select>
    </div>
  );
}

function DiffDetail({ flowId, search }: { flowId: string; search: DiffSearch }) {
  const t = useT();
  const navigate = useNavigate();
  const flow = useQuery(flowQueryOptions(flowId));
  if (flow.isPending) return <Loading />;
  if (flow.isError) return <ErrorNotice error={flow.error} />;
  const fallback = defaultPair(flow.data);
  const fromNumber = search.from ?? fallback.from;
  const toNumber = search.to ?? fallback.to;
  const from = versionOf(flow.data, fromNumber);
  const to = versionOf(flow.data, toNumber);
  const select = (side: "from" | "to") => (version: number) =>
    void navigate({
      to: flowRoutePaths.diff,
      params: { flowId },
      search: { ...search, from: fromNumber, to: toNumber, [side]: version },
    });
  return (
    <>
      <PageTitle className={styles.h1}>{t("flows.diff.title", { name: flow.data.name })}</PageTitle>
      <div className={styles.toolbar}>
        <VersionSelect
          label={t("flows.diff.from")}
          value={from?.version}
          flow={flow.data}
          onChange={select("from")}
        />
        <VersionSelect
          label={t("flows.diff.to")}
          value={to?.version}
          flow={flow.data}
          onChange={select("to")}
        />
      </div>
      {from === undefined || to === undefined ? (
        <p className={styles.notice}>{t("flows.diff.pick")}</p>
      ) : (
        <>
          <div className={styles.sideBySide}>
            <SideFacts flow={flow.data} version={from} side="from" />
            <SideFacts flow={flow.data} version={to} side="to" />
          </div>
          {from.version === to.version ? (
            <p className={styles.notice}>{t("flows.diff.same")}</p>
          ) : (
            <DiffBody flow={flow.data} from={from} to={to} />
          )}
        </>
      )}
    </>
  );
}

/**
 * `/admin/flows/$flowId/diff?from=<n>&to=<n>`: what changed between two versions (commits),
 * cell by cell and line by line, computed in the browser and rendered as text. By default
 * PROD on the left and TEST on the right, the change a promoter reviews.
 */
export function DiffPage(props: { flowId?: string } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const search: DiffSearch = useSearch({ strict: false });
  const raw = props.flowId ?? params.flowId;
  const flowId = typeof raw === "string" ? raw : "";
  const embedded = useEmbedded();
  const valid = FLOW_ID_RE.test(flowId);
  return (
    <div className={styles.page}>
      <p hidden={embedded}>
        {valid ? (
          <Link to={flowRoutePaths.flow} params={{ flowId }}>
            {t("flows.back.flow")}
          </Link>
        ) : (
          <Link to={flowRoutePaths.list}>{t("flows.back.list")}</Link>
        )}
      </p>
      <FlowGate>
        {() =>
          valid ? (
            <DiffDetail flowId={flowId} search={search} />
          ) : (
            <>
              <PageTitle className={styles.h1}>{t("flows.page.title")}</PageTitle>
              <p role="alert" className={styles.notice}>
                {t("flows.error.notFound")}
              </p>
            </>
          )
        }
      </FlowGate>
    </div>
  );
}
