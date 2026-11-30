import { useQuery } from "@tanstack/react-query";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";

import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import { DataTable, Window } from "../ui";
import { shadowQueryOptions, type ShadowEvaluation } from "./api";
import styles from "./Config.module.css";
import { barSegments, countsOf, type BarSegment } from "./lifecycle";
import { ErrorNotice, Loading } from "./parts";

const FILL: Readonly<Record<BarSegment["kind"], string | undefined>> = {
  same: styles.fillSame,
  newlyAllowed: styles.fillAllowed,
  newlyDenied: styles.fillDenied,
};

function Swatch({ kind }: { kind: BarSegment["kind"] }) {
  return (
    <svg className={styles.swatch} viewBox="0 0 14 14" aria-hidden="true" focusable="false">
      <rect width="14" height="14" rx="2" className={FILL[kind]} />
    </svg>
  );
}

function Bar({ evaluation }: { evaluation: ShadowEvaluation }) {
  const t = useT();
  const counts = countsOf(evaluation.counts);
  const segments = barSegments(counts);
  const label = t("config.shadow.bar", {
    decisions: counts.decisions,
    same: counts.same,
    allowed: counts.newlyAllowed,
    denied: counts.newlyDenied,
  });
  return (
    <li>
      <p>
        {t("config.shadow.window", {
          prod: evaluation.prodVersion,
          status: t(`config.shadow.status.${evaluation.status}`),
        })}{" "}
        <DateTime iso={evaluation.startedAt} />
        {evaluation.endedAt != null ? (
          <>
            {" – "}
            <DateTime iso={evaluation.endedAt} />
          </>
        ) : null}
      </p>
      <svg
        className={styles.chart}
        viewBox="0 0 100 10"
        preserveAspectRatio="none"
        role="img"
        aria-label={label}
      >
        {segments.map((segment) => (
          <rect
            key={segment.kind}
            x={segment.x}
            y={0}
            width={segment.width}
            height={10}
            className={FILL[segment.kind]}
          />
        ))}
      </svg>
      <p className={styles.muted}>{label}</p>
    </li>
  );
}

function Breakdown({ evaluations }: { evaluations: readonly ShadowEvaluation[] }) {
  const t = useT();
  const rows = evaluations.flatMap((evaluation) =>
    (evaluation.breakdown ?? []).map((row, index) => ({ key: `${evaluation.id}-${index}`, row })),
  );
  if (rows.length === 0) return <p className={styles.muted}>{t("config.shadow.noBreakdown")}</p>;
  return (
    <DataTable label={t("config.shadow.breakdown")}>
      <thead>
        <tr>
          <th scope="col">{t("config.shadow.role")}</th>
          <th scope="col">{t("config.shadow.action")}</th>
          <th scope="col">{t("config.shadow.ticketType")}</th>
          <th scope="col">{t("config.shadow.reasons")}</th>
          <th scope="col">{t("config.shadow.same")}</th>
          <th scope="col">{t("config.shadow.newlyAllowed")}</th>
          <th scope="col">{t("config.shadow.newlyDenied")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({ key, row }) => {
          const counts = countsOf(row.counts);
          return (
            <tr key={key}>
              <td>{t(`roles.role.${row.role}`)}</td>
              <td className={styles.mono}>{row.action}</td>
              <td>
                {row.ticketType != null ? t(`ticket.type.${row.ticketType}`) : t("config.none")}
              </td>
              <td className={styles.mono}>{`${row.prodReason} → ${row.candidateReason}`}</td>
              <td>{counts.same}</td>
              <td>{counts.newlyAllowed}</td>
              <td>{counts.newlyDenied}</td>
            </tr>
          );
        })}
      </tbody>
    </DataTable>
  );
}

/**
 * The shadow evaluation of a candidate (ADR 0017 section 2, step 3): the candidate decided
 * every PROD authorization next to PROD, and only counts were kept. One stacked bar per
 * evaluation window (same, newly allowed, newly denied), drawn as inline SVG with token
 * classes (no inline style, strict CSP), and the same numbers as text and in the
 * breakdown table per role, action, ticket type and reason pair. No user, ticket or value.
 */
export function ShadowChart({ domain, version }: { domain: ConfigDomainId; version: number }) {
  const t = useT();
  const shadow = useQuery(shadowQueryOptions(domain, version));
  return (
    <Window id="config-version.shadow" title={t("config.shadow.title")} icon="chart">
      <p className={styles.muted}>{t("config.shadow.intro")}</p>
      {shadow.isPending ? <Loading /> : null}
      {shadow.isError ? <ErrorNotice error={shadow.error} /> : null}
      {shadow.data !== undefined && shadow.data.length === 0 ? (
        <p className={styles.muted}>{t("config.shadow.none")}</p>
      ) : null}
      {shadow.data !== undefined && shadow.data.length > 0 ? (
        <>
          <ul className={styles.legend}>
            {(["same", "newlyAllowed", "newlyDenied"] as const).map((kind) => (
              <li key={kind}>
                <Swatch kind={kind} />
                {t(`config.shadow.${kind}`)}
              </li>
            ))}
          </ul>
          <ul className={styles.bars}>
            {shadow.data.map((evaluation) => (
              <Bar key={evaluation.id} evaluation={evaluation} />
            ))}
          </ul>
          <Breakdown evaluations={shadow.data} />
        </>
      ) : null}
    </Window>
  );
}
