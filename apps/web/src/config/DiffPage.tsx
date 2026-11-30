import { useQuery } from "@tanstack/react-query";
import { useParams, useSearch } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { DataTable, Window } from "../ui";
import type { ConfigAccess } from "./access";
import { diffQueryOptions, type ConfigDiff, type DiffLine } from "./api";
import styles from "./Config.module.css";
import { diffMatrices, unifiedLines, type Matrix, type TextDiffKind } from "./matrix";
import { ConfigGate, ConfigPageHeader, DirectionBadge, Loading, ReadFailed } from "./parts";
import { parseDomain, parseVersion, versionHref, type DiffSearch } from "./paths";

function Value({ value }: { value: string | null }) {
  const t = useT();
  return <span className={styles.cellValue}>{value ?? t("config.diff.noGrant")}</span>;
}

function MatrixTable({
  matrix,
  caption,
  columnLabel,
}: {
  matrix: Matrix;
  caption: string;
  columnLabel: (column: string) => string;
}) {
  const t = useT();
  if (matrix.rows.length === 0) return null;
  return (
    <div className={styles.tableWrap}>
      <table className={`${styles.table} ${styles.matrix}`}>
        <caption className={styles.caption}>{caption}</caption>
        <thead>
          <tr>
            <th scope="col">{t("config.diff.role")}</th>
            {matrix.columns.map((column) => (
              <th key={column} scope="col">
                {columnLabel(column)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {matrix.rows.map((row) => (
            <tr key={row}>
              <th scope="row">{t(`roles.role.${row}`)}</th>
              {matrix.columns.map((column) => {
                const cell = matrix.cells.get(row)?.get(column);
                if (cell === undefined) {
                  return (
                    <td key={column} className={styles.cellUnchanged}>
                      {t("config.diff.unchanged")}
                    </td>
                  );
                }
                return (
                  <td key={column}>
                    <span className={styles.cell} data-direction={cell.direction} title={cell.path}>
                      <span className={styles.cellWord}>
                        {t(`config.direction.${cell.direction}`)}
                      </span>
                      <Value value={cell.before} />
                      <span className={visuallyHidden}>{t("config.diff.to")}</span>
                      <span aria-hidden="true" className={styles.cellValue}>
                        ↓
                      </span>
                      <Value value={cell.after} />
                    </span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function OtherLines({ lines }: { lines: readonly DiffLine[] }) {
  const t = useT();
  if (lines.length === 0) return null;
  return (
    <DataTable label={t("config.diff.other")}>
      <thead>
        <tr>
          <th scope="col">{t("config.diff.area")}</th>
          <th scope="col">{t("config.diff.path")}</th>
          <th scope="col">{t("config.diff.before")}</th>
          <th scope="col">{t("config.diff.after")}</th>
          <th scope="col">{t("config.diff.direction")}</th>
        </tr>
      </thead>
      <tbody>
        {lines.map((line) => (
          <tr key={line.path}>
            <td>{t(`config.area.${line.area}`)}</td>
            <td className={styles.mono}>{line.path}</td>
            <td className={styles.mono}>{line.before ?? t("config.diff.noGrant")}</td>
            <td className={styles.mono}>{line.after ?? t("config.diff.noGrant")}</td>
            <td>
              <DirectionBadge direction={line.direction} />
            </td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

const LINE_CLASS: Readonly<Record<TextDiffKind, string | undefined>> = {
  add: styles.lineAdd,
  remove: styles.lineRemove,
  hunk: styles.lineHunk,
  context: styles.lineContext,
};

function TextDiff({ diff }: { diff: ConfigDiff }) {
  const t = useT();
  const files = diff.text ?? [];
  return (
    <Window id="config-diff.text" title={t("config.diff.text")} icon="code">
      <p className={styles.muted}>{t("config.diff.text.intro")}</p>
      {files.length === 0 ? <p className={styles.muted}>{t("config.diff.text.none")}</p> : null}
      {files.map((file) => (
        <div key={file.path}>
          <h3 className={`${styles.h3} ${styles.mono}`}>{file.path}</h3>
          <pre className={`${styles.pre} ${styles.diff}`}>
            <code>
              {unifiedLines(file.unifiedDiff).map((line, index) => (
                <span key={index} className={LINE_CLASS[line.kind]}>
                  {line.kind === "add" || line.kind === "remove" ? (
                    <span className={visuallyHidden}>{t(`config.diff.line.${line.kind}`)}</span>
                  ) : null}
                  {line.text}
                </span>
              ))}
            </code>
          </pre>
        </div>
      ))}
    </Window>
  );
}

function Diff({
  domain,
  number,
  against,
  access,
}: {
  domain: ConfigDomainId;
  number: number;
  against: string;
  access: Exclude<ConfigAccess, "none">;
}) {
  const t = useT();
  const diff = useQuery(diffQueryOptions(domain, number, against));
  if (diff.isPending) return <Loading />;
  if (diff.isError) return <ReadFailed error={diff.error} access={access} />;
  const matrices = diffMatrices(diff.data.lines ?? []);
  const empty = (diff.data.lines ?? []).length === 0;
  return (
    <>
      <Window
        id="config-diff.structural"
        title={t("config.diff.structural")}
        icon="layers"
        initiallyActive
      >
        <p className={styles.muted}>{t("config.diff.structural.intro")}</p>
        <p>
          {t("config.diff.counts", {
            wider: matrices.counts.wider,
            narrower: matrices.counts.narrower,
            both: matrices.counts.both,
          })}
        </p>
        <ul className={styles.legend}>
          {(["wider", "narrower", "both"] as const).map((direction) => (
            <li key={direction}>
              <DirectionBadge direction={direction} /> {t(`config.direction.${direction}.hint`)}
            </li>
          ))}
        </ul>
        {empty ? <p className={styles.notice}>{t("config.diff.empty")}</p> : null}
        <MatrixTable
          matrix={matrices.actions}
          caption={t("config.diff.actions")}
          columnLabel={(action) => action}
        />
        <MatrixTable
          matrix={matrices.typeReads}
          caption={t("config.diff.typeReads")}
          columnLabel={(type) => t(`ticket.type.${type}`)}
        />
        <OtherLines lines={matrices.other} />
      </Window>
      <TextDiff diff={diff.data} />
    </>
  );
}

/**
 * "Version 2 against v1": the version compared with comes from the diff once the gate let
 * it load (this reads the same query and never asks the API itself), or from the address.
 */
function DiffHeader({
  domain,
  number,
  against,
}: {
  domain: ConfigDomainId;
  number: number;
  against: string;
}) {
  const t = useT();
  const diff = useQuery({ ...diffQueryOptions(domain, number, against), enabled: false });
  const base = diff.data?.againstVersion ?? parseVersion(against);
  return (
    <ConfigPageHeader
      trail={[
        { label: t(`config.domain.${domain}`) },
        {
          label: t("config.crumb.version", { version: number }),
          href: versionHref(domain, number),
        },
        { label: t("config.crumb.diff") },
      ]}
      title={
        base === undefined
          ? t("config.diff.titleProd", { version: number })
          : t("config.diff.title", { version: number, against: base })
      }
    />
  );
}

/**
 * /admin/access-config/$domain/versions/$version/diff?against=prod|<n>: what is reviewed is
 * the compiled value (CF-T3). The structural diff as a role × action matrix of the action
 * scopes and a role × ticket type matrix of the per-type reads, each changed cell marked
 * wider or narrower (a word and a theme colour), the other changed lines as a table, and
 * the text diff of the documents underneath, as text. Workstation look (RD-025): a page
 * header with the breadcrumb of the sidebar, the compiled rules and the text diff as
 * windows.
 */
export function DiffPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const search: DiffSearch = useSearch({ strict: false });
  const domain = parseDomain(params.domain);
  const number = parseVersion(params.version);
  const against = search.against ?? "prod";
  return (
    <div className={styles.page}>
      {domain !== undefined && number !== undefined ? (
        <DiffHeader domain={domain} number={number} against={against} />
      ) : (
        <ConfigPageHeader trail={[]} title={t("config.page.title")} />
      )}
      <ConfigGate>
        {(access) =>
          domain !== undefined && number !== undefined ? (
            <Diff domain={domain} number={number} against={against} access={access} />
          ) : (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          )
        }
      </ConfigGate>
    </div>
  );
}
