import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";

import { useT } from "../i18n";
import { Chip, DataTable, PageHeader, Window, type Crumb } from "../ui";
import styles from "./Compliance.module.css";
import { frameworksPageLabel } from "./labels";
import { Disclaimer, Heading, LoadError, Loading } from "./parts";
import {
  coverage,
  frameworkQueryOptions,
  frameworksQueryOptions,
  isCovered,
  type ControlFramework,
} from "./queries";
import { complianceRoutePaths } from "./paths";

/**
 * Coverage of one framework: the sentence, a native meter and the hint. With `level`, a
 * heading names it (a framework in the list); without, the window's title does and the
 * meter carries the name itself. The meter is native: accessible and styled without inline
 * styles (strict CSP).
 */
function CoverageSummary({ framework, level }: { framework: ControlFramework; level?: number }) {
  const t = useT();
  const value = coverage(framework);
  const id = `coverage-${framework.id}`;
  return (
    <div className={styles.coverage}>
      {level === undefined ? null : (
        <Heading level={level} id={id}>
          {t("compliance.coverage.title")}
        </Heading>
      )}
      <p>
        {value.total === 0
          ? t("compliance.coverage.none")
          : t("compliance.coverage.summary", {
              covered: value.covered,
              total: value.total,
              percent: value.percent,
            })}
      </p>
      <meter
        className={styles.meter}
        min={0}
        max={100}
        value={value.percent}
        {...(level === undefined
          ? { "aria-label": t("compliance.coverage.title") }
          : { "aria-labelledby": id })}
      />

      <p className={styles.muted}>{t("compliance.coverage.hint")}</p>
    </div>
  );
}

/** "Compliance › NIS2 measures": the label follows the framework list, as the sidebar does. */
function useFrameworksCrumb(): Crumb & { label: string } {
  const t = useT();
  const frameworks = useQuery(frameworksQueryOptions);
  return { label: frameworksPageLabel(frameworks.data, t), href: complianceRoutePaths.frameworks };
}

/**
 * Control frameworks ("NIS2 measures" while there is one): coverage per framework, then
 * per control the mapped capabilities, the evidence queries and the controls outside
 * KNOTS's scope. Workstation windows under a page header (RD-023, ADR 0020 U1 and U3).
 */
export function FrameworksPage() {
  const t = useT();
  const query = useQuery(frameworksQueryOptions);
  const label = frameworksPageLabel(query.data, t);
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.compliance") }, { label }]}
        title={label}
        description={<p>{t("compliance.frameworks.intro")}</p>}
      >
        <Disclaimer detail />
      </PageHeader>
      {query.isPending ? <Loading /> : null}
      {query.isError ? <LoadError onRetry={() => void query.refetch()} /> : null}
      {query.data?.length === 0 ? <p>{t("compliance.frameworks.empty")}</p> : null}
      {query.data !== undefined && query.data.length > 0 ? (
        <Window
          id="compliance.frameworks"
          title={t("compliance.frameworks.window")}
          icon="seal"
          note={t("compliance.frameworks.windowNote")}
          initiallyActive
        >
          <ul className={styles.cards}>
            {query.data.map((framework) => (
              <li key={framework.id} className={styles.card}>
                <h3 className={styles.h3}>
                  <Link
                    to={complianceRoutePaths.framework}
                    params={{ frameworkId: framework.id }}
                    aria-label={t("compliance.frameworks.open", { name: framework.name })}
                  >
                    {framework.name}
                  </Link>
                </h3>
                <p className={styles.muted}>
                  {t("compliance.frameworks.version", { version: framework.version })}
                  {" · "}
                  {t("compliance.frameworks.controls", { count: framework.controls.length })}
                </p>
                <CoverageSummary framework={framework} level={4} />
              </li>
            ))}
          </ul>
        </Window>
      ) : null}
    </div>
  );
}

function ControlsTable({ framework }: { framework: ControlFramework }) {
  const t = useT();
  const inScope = framework.controls.filter((c) => c.outOfScope !== true);
  const head = {
    id: t("compliance.controls.id"),
    name: t("compliance.controls.name"),
    capabilities: t("compliance.controls.capabilities"),
    evidence: t("compliance.controls.evidence"),
    status: t("compliance.controls.status"),
  };
  return (
    <DataTable label={t("compliance.controls.caption")} stack>
      <thead>
        <tr>
          <th scope="col">{head.id}</th>
          <th scope="col">{head.name}</th>
          <th scope="col">{head.capabilities}</th>
          <th scope="col">{head.evidence}</th>
          <th scope="col">{head.status}</th>
        </tr>
      </thead>
      <tbody>
        {inScope.map((control) => {
          const capabilities = control.capabilities ?? [];
          const evidence = control.evidenceQueries ?? [];
          return (
            <tr key={control.id}>
              <th scope="row" className={`${styles.mono} ${styles.id}`}>
                {control.id}
              </th>
              <td data-label={head.name}>{control.title}</td>
              <td data-label={head.capabilities}>
                {capabilities.length === 0 ? (
                  <span className={styles.muted}>{t("compliance.controls.noCapability")}</span>
                ) : (
                  <ul className={styles.chips}>
                    {capabilities.map((capability) => (
                      <li key={capability}>
                        <Chip>{t(`capability.${capability}`)}</Chip>
                      </li>
                    ))}
                  </ul>
                )}
              </td>
              <td data-label={head.evidence}>
                {evidence.length === 0 ? (
                  <span className={styles.muted}>{t("compliance.controls.noEvidence")}</span>
                ) : (
                  <ul className={styles.chips}>
                    {evidence.map((queryId) => (
                      <li
                        key={queryId}
                        aria-label={t("compliance.controls.evidenceQuery", { id: queryId })}
                      >
                        <Chip shape="box" mono>
                          {queryId}
                        </Chip>
                      </li>
                    ))}
                  </ul>
                )}
              </td>
              <td data-label={head.status}>
                {isCovered(control) ? (
                  <Chip tone="success">{t("compliance.controls.covered")}</Chip>
                ) : (
                  <Chip tone="warning">{t("compliance.controls.gap")}</Chip>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </DataTable>
  );
}

export function FrameworkPage() {
  const t = useT();
  const { frameworkId } = useParams({ strict: false });
  const query = useQuery(frameworkQueryOptions(frameworkId ?? ""));
  const framework = query.data;
  const frameworksCrumb = useFrameworksCrumb();
  const outOfScope = framework?.controls.filter((c) => c.outOfScope === true) ?? [];
  const value = framework === undefined ? undefined : coverage(framework);
  const title = framework?.name ?? frameworksCrumb.label;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.compliance") }, frameworksCrumb, { label: title }]}
        chips={
          framework === undefined ? undefined : (
            <Chip shape="box" mono>
              {t("compliance.frameworks.version", { version: framework.version })}
            </Chip>
          )
        }
        title={title}
      >
        <Disclaimer detail />
      </PageHeader>
      {query.isPending ? <Loading /> : null}
      {query.isError ? <LoadError onRetry={() => void query.refetch()} /> : null}
      {framework !== undefined && value !== undefined ? (
        <div className={styles.windows}>
          <Window
            id="compliance.coverage"
            title={t("compliance.coverage.title")}
            icon="chart"
            initiallyActive
          >
            <CoverageSummary framework={framework} />
          </Window>
          <Window
            id="compliance.controls"
            title={t("compliance.controls.title")}
            icon="rule"
            note={
              value.total === 0
                ? undefined
                : t("compliance.controls.note", { covered: value.covered, total: value.total })
            }
          >
            <ControlsTable framework={framework} />
          </Window>
          <Window id="compliance.out-of-scope" title={t("compliance.outOfScope.title")} icon="list">
            {outOfScope.length === 0 ? (
              <p className={styles.muted}>{t("compliance.outOfScope.empty")}</p>
            ) : (
              <>
                <p className={styles.muted}>{t("compliance.outOfScope.intro")}</p>
                <ul className={styles.plainList}>
                  {outOfScope.map((control) => (
                    <li key={control.id}>
                      <span className={styles.mono}>{control.id}</span> {control.title}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Window>
        </div>
      ) : null}
    </div>
  );
}
