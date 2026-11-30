import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useId } from "react";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { diffQueryOptions, type ConnectorDiff, type ConnectorDiffLine } from "./api";
import { ErrorNotice, Loading, css, styles } from "./parts";
import { connectorRoutePaths } from "./paths";

const DIRECTION_CLASS: Readonly<Record<ConnectorDiffLine["direction"], string | undefined>> = {
  wider: css.wider,
  narrower: css.narrower,
  both: css.both,
};

const LINE_CLASS: Readonly<Record<ConnectorDiffLine["direction"], string | undefined>> = {
  wider: css.lineWider,
  narrower: css.lineNarrower,
  both: css.lineWider,
};

function where(line: ConnectorDiffLine): string {
  return line.requestName ?? line.actionId ?? line.field ?? "";
}

export function StructuralDiff({ diff }: { diff: ConnectorDiff }) {
  const t = useT();
  const lines = diff.lines ?? [];
  if (lines.length === 0) return <p className={styles.muted}>{t("connectors.diff.noLines")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>
          {t("connectors.diff.caption", { version: diff.version, against: diff.againstVersion })}
        </caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.diff.area")}</th>
            <th scope="col">{t("connectors.diff.path")}</th>
            <th scope="col">{t("connectors.diff.before")}</th>
            <th scope="col">{t("connectors.diff.after")}</th>
            <th scope="col">{t("connectors.diff.direction")}</th>
          </tr>
        </thead>
        <tbody>
          {lines.map((line, index) => (
            <tr
              key={`${line.path}:${String(index)}`}
              className={LINE_CLASS[line.direction]}
              data-direction={line.direction}
            >
              <th scope="row">
                {t(`connectors.diff.areaName.${line.area}`)}
                {where(line) !== "" ? (
                  <>
                    {" "}
                    <code className={styles.mono}>{where(line)}</code>
                  </>
                ) : null}
              </th>
              <td className={styles.mono}>{line.path}</td>
              <td className={styles.mono}>{line.before ?? t("connectors.diff.added")}</td>
              <td className={styles.mono}>{line.after ?? t("connectors.diff.removed")}</td>
              <td>
                <span className={DIRECTION_CLASS[line.direction]}>
                  {t(`connectors.diff.dir.${line.direction}`)}
                </span>
                {line.ownerApproval === true ? (
                  <span className={styles.muted}> {t("connectors.diff.ownerApproval")}</span>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function lineClass(line: string): {
  className: string | undefined;
  prefix: "add" | "del" | "same";
} {
  if (line.startsWith("+") && !line.startsWith("+++"))
    return { className: styles.lineAdd, prefix: "add" };
  if (line.startsWith("-") && !line.startsWith("---"))
    return { className: styles.lineDel, prefix: "del" };
  return { className: styles.lineSame, prefix: "same" };
}

export function TextDiff({ diff }: { diff: ConnectorDiff }) {
  const t = useT();
  const files = diff.text ?? [];
  if (files.length === 0) return <p className={styles.muted}>{t("connectors.diff.noText")}</p>;
  return (
    <>
      {files.map((file) => (
        <section key={file.path} aria-label={t("connectors.diff.fileLabel", { path: file.path })}>
          <h4 className={styles.h4}>
            <code className={styles.mono}>{file.path}</code>
          </h4>
          <pre className={`${styles.pre} ${styles.diff}`}>
            {file.unifiedDiff.split("\n").map((line, index) => {
              const { className, prefix } = lineClass(line);
              return (
                <span key={index} className={className}>
                  {prefix !== "same" ? (
                    <span className={visuallyHidden}>{t(`connectors.diff.line.${prefix}`)}</span>
                  ) : null}
                  {`${line}\n`}
                </span>
              );
            })}
          </pre>
        </section>
      ))}
    </>
  );
}

/**
 * The changes of a version (ADR 0018 section 7): the structural diff of the compiled
 * definitions (requests, effects, mappings, actions, limits), wider in the warning colour
 * and narrower in the success colour, the word always written too; then the text diff of
 * the files. Values are definition content only (method, path template, pointer, limit),
 * never a record value; everything is rendered as text.
 */
export function DiffPanel({
  connectorId,
  version,
  against,
  choices,
}: {
  connectorId: string;
  version: number;
  /** `prod` or a version number. */
  against: string;
  /** Other version numbers to compare with (empty for the owner review). */
  choices: readonly number[];
}) {
  const t = useT();
  const navigate = useNavigate();
  const headingId = useId();
  const selectId = useId();
  const diff = useQuery(diffQueryOptions(connectorId, version, against));
  return (
    <section className={styles.panel} aria-labelledby={headingId} id="changes">
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.diff.title")}
      </h2>
      <p className={styles.muted}>{t("connectors.diff.intro")}</p>
      <div className={styles.toolbar}>
        <label htmlFor={selectId} className={styles.label}>
          {t("connectors.diff.against")}
        </label>
        <select
          id={selectId}
          className={styles.select}
          value={against}
          onChange={(event) =>
            void navigate({
              to: connectorRoutePaths.version,
              params: { connectorId, version: String(version) },
              search: { against: event.target.value },
              hash: "changes",
            })
          }
        >
          <option value="prod">{t("connectors.diff.againstProd")}</option>
          {choices
            .filter((choice) => choice !== version)
            .map((choice) => (
              <option key={choice} value={String(choice)}>
                {t("connectors.version.short", { version: choice })}
              </option>
            ))}
        </select>
      </div>
      {diff.isPending ? <Loading /> : null}
      {diff.isError ? <ErrorNotice error={diff.error} /> : null}
      {diff.data !== undefined ? (
        <>
          <p className={styles.muted} data-summary="diff">
            {[
              diff.data.readsChanged ? t("connectors.changes.reads") : undefined,
              diff.data.actionsChanged ? t("connectors.changes.actions") : undefined,
              diff.data.ownerApprovalRequired ? t("connectors.changes.owner") : undefined,
            ]
              .filter((part): part is string => part !== undefined)
              .join(", ") || t("connectors.changes.none")}
          </p>
          <h3 className={styles.h3}>{t("connectors.diff.structural")}</h3>
          <StructuralDiff diff={diff.data} />
          <h3 className={styles.h3}>{t("connectors.diff.text")}</h3>
          <TextDiff diff={diff.data} />
        </>
      ) : null}
    </section>
  );
}
