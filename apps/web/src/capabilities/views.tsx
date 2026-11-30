import { useQuery } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";

import { diffCells, type CellChange } from "../flows/diff";
import { useLocale, useT } from "../i18n";
import { Button, DataTable, Window } from "../ui";
import {
  evidenceQueryOptions,
  notebookVersionQueryOptions,
  type Notebook,
  type NotebookEvidence,
  type NotebookVersionDetail,
} from "./api";
import styles from "./Capabilities.module.css";
import { EquivalenceRunList } from "./equivalence";
import { parseRequests, type DeclaredRequest } from "./requests";
import { shortSha, utcTime } from "./format";
import { ErrorNotice, Loading } from "./parts";
import { notebookHref, type CapabilityName } from "./paths";
import { GateChecklist, newestFirst } from "./versions";
import { WaiverHistory } from "./waiver";
import { describeJson, requestTemplate } from "./windows";

/**
 * The notebook page's views besides its overview: the evidence bundle of one version for
 * internal audit (reading it is audited, `notebook.evidence_read`), and the diff between
 * two versions: the structural diff of the declared requests and the code diff of the
 * cells. Ids, hashes and counts only; cell sources are shown as text.
 */
function download(evidence: NotebookEvidence, name: string) {
  const blob = new Blob([`${JSON.stringify(evidence, null, 2)}\n`], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function IdList({ title, ids }: { title: string; ids: readonly string[] }) {
  const t = useT();
  return (
    <>
      <dt>{title}</dt>
      <dd>
        {ids.length === 0 ? (
          t("capabilities.none")
        ) : (
          <ul className={styles.idList}>
            {ids.map((id) => (
              <li key={id} className={styles.mono}>
                {id}
              </li>
            ))}
          </ul>
        )}
      </dd>
    </>
  );
}

export function EvidenceView({
  capability,
  stem,
  version,
}: {
  capability: CapabilityName;
  stem: string;
  version: number;
}) {
  const t = useT();
  const locale = useLocale();
  const evidence = useQuery({ ...evidenceQueryOptions(capability, stem, version), retry: false });
  return (
    <Window
      id="notebook.evidence"
      title={t("capabilities.evidence.title", { version })}
      icon="seal"
      initiallyActive
    >
      <p className={styles.notice}>{t("capabilities.evidence.audited")}</p>
      {evidence.isPending ? <Loading /> : null}
      {evidence.isError ? <ErrorNotice error={evidence.error} /> : null}
      {evidence.data === undefined ? null : (
        <>
          <dl className={styles.facts}>
            <dt>{t("capabilities.version.commit")}</dt>
            <dd className={styles.mono}>{evidence.data.version.commitSha}</dd>
            <dt>{t("capabilities.evidence.notebookHash")}</dt>
            <dd className={styles.mono}>{evidence.data.version.notebookSha256}</dd>
            <dt>{t("capabilities.version.author")}</dt>
            <dd>{evidence.data.version.author}</dd>
            <dt>{t("capabilities.version.deployedBy")}</dt>
            <dd>{evidence.data.version.deployedBy ?? t("capabilities.none")}</dd>
            <dt>{t("capabilities.version.promotedBy")}</dt>
            <dd>{evidence.data.version.promotedBy ?? t("capabilities.none")}</dd>
            <dt>{t("capabilities.version.justification")}</dt>
            <dd data-fact="justification">
              {evidence.data.version.justification ?? t("capabilities.none")}
            </dd>
            <IdList
              title={t("capabilities.evidence.approvals")}
              ids={evidence.data.approvalIds ?? []}
            />
            <IdList title={t("capabilities.evidence.tests")} ids={evidence.data.testRunIds ?? []} />
            <IdList
              title={t("capabilities.evidence.scenarios")}
              ids={evidence.data.scenarioRunIds ?? []}
            />
            <IdList
              title={t("capabilities.evidence.shadows")}
              ids={evidence.data.shadowRunIds ?? []}
            />
            <EquivalenceRunList
              capability={capability}
              title={t("capabilities.evidence.equivalence")}
              ids={evidence.data.equivalenceRunIds ?? []}
            />
            <IdList
              title={t("capabilities.evidence.canaries")}
              ids={evidence.data.canaryRunIds ?? []}
            />
            <dt>{t("capabilities.evidence.generated")}</dt>
            <dd>{utcTime(evidence.data.generatedAt, locale, new Date())}</dd>
          </dl>
          {evidence.data.gate == null ? null : <GateChecklist gate={evidence.data.gate} />}
          <WaiverHistory waivers={evidence.data.shadowWaivers ?? []} />
          <div className={styles.toolbar}>
            <Button
              onClick={() =>
                download(evidence.data, `evidence-${capability}-${stem}-v${String(version)}.json`)
              }
            >
              {t("capabilities.evidence.download")}
            </Button>
          </div>
        </>
      )}
    </Window>
  );
}

export type RequestChange =
  | { name: string; kind: "added" | "removed"; after?: DeclaredRequest; before?: DeclaredRequest }
  | { name: string; kind: "changed"; fields: { field: string; before: string; after: string }[] };

const REQUEST_FIELDS = [
  "method",
  "path",
  "query",
  "headers",
  "effect",
  "paging",
  "response",
  "record",
  "body",
  "params",
  "dryRun",
  "idempotency",
  "statements",
] as const;

/** The structural diff of two versions' declared requests, by request name. */
export function diffRequests(
  before: ReadonlyMap<string, DeclaredRequest>,
  after: ReadonlyMap<string, DeclaredRequest>,
): RequestChange[] {
  const names = [...new Set([...before.keys(), ...after.keys()])].sort();
  const changes: RequestChange[] = [];
  const field = (request: DeclaredRequest, name: string): unknown =>
    name === "method" || name === "path" || name === "effect" || name === "query"
      ? request[name]
      : request.rest[name];
  for (const name of names) {
    const old = before.get(name);
    const next = after.get(name);
    if (old === undefined && next !== undefined) changes.push({ name, kind: "added", after: next });
    else if (old !== undefined && next === undefined) {
      changes.push({ name, kind: "removed", before: old });
    } else if (old !== undefined && next !== undefined) {
      const fields = REQUEST_FIELDS.flatMap((key) => {
        const a = describeJson(field(old, key), 2000);
        const b = describeJson(field(next, key), 2000);
        return a === b ? [] : [{ field: key, before: a, after: b }];
      });
      if (fields.length > 0) changes.push({ name, kind: "changed", fields });
    }
  }
  return changes;
}

function RequestDiff({ from, to }: { from: NotebookVersionDetail; to: NotebookVersionDetail }) {
  const t = useT();
  const changes = diffRequests(
    parseRequests(from.meta.requests).requests,
    parseRequests(to.meta.requests).requests,
  );
  return (
    <Window id="notebook.diff-requests" title={t("capabilities.diff.requests")} icon="list">
      {changes.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.diff.requestsSame")}</p>
      ) : (
        <DataTable label={t("capabilities.diff.requestsCaption")} stack>
          <thead>
            <tr>
              <th scope="col">{t("capabilities.requests.name")}</th>
              <th scope="col">{t("capabilities.diff.change")}</th>
              <th scope="col">{t("capabilities.diff.before")}</th>
              <th scope="col">{t("capabilities.diff.after")}</th>
            </tr>
          </thead>
          <tbody>
            {changes.flatMap((change) =>
              change.kind === "changed"
                ? change.fields.map((field) => (
                    <tr key={`${change.name}-${field.field}`}>
                      <td className={styles.mono}>{change.name}</td>
                      <td>{t("capabilities.diff.changedField", { field: field.field })}</td>
                      <td className={styles.mono}>{field.before}</td>
                      <td className={styles.mono}>{field.after}</td>
                    </tr>
                  ))
                : [
                    <tr key={change.name}>
                      <td className={styles.mono}>{change.name}</td>
                      <td>{t(`capabilities.diff.${change.kind}`)}</td>
                      <td className={styles.mono}>
                        {change.before === undefined ? "" : requestTemplate(change.before)}
                      </td>
                      <td className={styles.mono}>
                        {change.after === undefined ? "" : requestTemplate(change.after)}
                      </td>
                    </tr>,
                  ],
            )}
          </tbody>
        </DataTable>
      )}
    </Window>
  );
}

function CodeChange({ change }: { change: CellChange }) {
  const t = useT();
  if (change.kind === "same") return null;
  if (change.kind === "changed") {
    return (
      <li>
        <p className={styles.small}>{t("capabilities.diff.cellChanged", { index: change.to })}</p>
        <pre className={styles.pre}>
          {change.lines.map((line, index) => (
            <span key={index} className={styles.diffLine} data-op={line.op}>
              {line.op === "add" ? "+ " : line.op === "del" ? "- " : "  "}
              {line.text}
              {"\n"}
            </span>
          ))}
        </pre>
      </li>
    );
  }
  const cell = change.cell;
  return (
    <li>
      <p className={styles.small}>
        {change.kind === "added"
          ? t("capabilities.diff.cellAdded", { index: change.to })
          : t("capabilities.diff.cellRemoved", { index: change.from })}
      </p>
      <pre className={styles.pre}>
        <span className={styles.diffLine} data-op={change.kind === "added" ? "add" : "del"}>
          {cell.source}
        </span>
      </pre>
    </li>
  );
}

function CodeDiff({ from, to }: { from: NotebookVersionDetail; to: NotebookVersionDetail }) {
  const t = useT();
  const cells = (detail: NotebookVersionDetail) =>
    detail.notebook.cells.map((cell) => ({ cellType: cell.cellType, source: cell.source }));
  const changes = diffCells(cells(from), cells(to)).filter((change) => change.kind !== "same");
  return (
    <Window id="notebook.diff-code" title={t("capabilities.diff.code")} icon="code">
      {changes.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.diff.codeSame")}</p>
      ) : (
        <ol className={styles.plainList}>
          {changes.map((change, index) => (
            <CodeChange key={index} change={change} />
          ))}
        </ol>
      )}
    </Window>
  );
}

export function DiffView({
  capability,
  stem,
  notebook,
  from: fromWanted,
  to: toWanted,
}: {
  capability: CapabilityName;
  stem: string;
  notebook: Notebook;
  from: number | undefined;
  to: number | undefined;
}) {
  const t = useT();
  const router = useRouter();
  const versions = newestFirst(notebook);
  const to = toWanted ?? notebook.testVersion ?? versions[0]?.version;
  const from =
    fromWanted ??
    notebook.prodVersion ??
    versions.find((v) => to !== undefined && v.version < to)?.version;
  const fromDetail = useQuery({
    ...notebookVersionQueryOptions(capability, stem, from ?? 1),
    enabled: from !== undefined,
  });
  const toDetail = useQuery({
    ...notebookVersionQueryOptions(capability, stem, to ?? 1),
    enabled: to !== undefined,
  });
  const pick = (side: "from" | "to") => (value: string) =>
    void router.navigate({
      href: notebookHref({ capability, stem }, { view: "diff", from, to, [side]: Number(value) }),
    });
  return (
    <>
      <div className={styles.toolbar}>
        {(["from", "to"] as const).map((side) => (
          <label key={side} className={styles.select}>
            {t(`capabilities.diff.${side}`)}{" "}
            <select
              value={side === "from" ? from : to}
              onChange={(e) => pick(side)(e.target.value)}
            >
              {versions.map((version) => (
                <option key={version.version} value={version.version}>
                  {t("capabilities.diff.option", {
                    version: version.version,
                    commit: shortSha(version.commitSha),
                    status: t(`capabilities.status.${version.status}`),
                  })}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
      {from === undefined || to === undefined ? (
        <p className={styles.muted}>{t("capabilities.diff.pick")}</p>
      ) : fromDetail.isPending || toDetail.isPending ? (
        <Loading />
      ) : fromDetail.isError ? (
        <ErrorNotice error={fromDetail.error} />
      ) : toDetail.isError ? (
        <ErrorNotice error={toDetail.error} />
      ) : (
        <>
          <RequestDiff from={fromDetail.data} to={toDetail.data} />
          <CodeDiff from={fromDetail.data} to={toDetail.data} />
        </>
      )}
    </>
  );
}
