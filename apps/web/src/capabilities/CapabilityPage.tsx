import { useQuery } from "@tanstack/react-query";
import { useLocation, useParams } from "@tanstack/react-router";
import { useEffect } from "react";

import { sourceCardId } from "../admin/attention";

import { useLocale, useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import {
  Chip,
  Classification,
  DataTable,
  Layer,
  PageHeader,
  Severity,
  Warning,
  Window,
} from "../ui";
import {
  capabilityQueryOptions,
  connectionQueryOptions,
  type ActEntry,
  type BronzeCard,
  type CapabilityPage as CapabilityPageData,
  type DatasetFreshness,
  type DatasetSchema,
  type DecideEntry,
  type GoldCard,
  type SilverCard,
} from "./api";
import { SyncButton, useProducts } from "./CapabilitiesPage";
import styles from "./Capabilities.module.css";
import { compactCount, count, dayLabel, span, shortSha, utcTime } from "./format";
import {
  AccessGate,
  ErrorNotice,
  Loading,
  NotebookLine,
  NotebookLink,
  VersionChips,
  type CapabilityAccess,
} from "./parts";
import { Owner } from "./owner";
import { capabilityHref, capabilityOf, capabilityRoutePaths, type CapabilityName } from "./paths";

function FreshnessLine({ freshness }: { freshness: DatasetFreshness | undefined }) {
  const t = useT();
  if (freshness === undefined) return null;
  return (
    <p className={styles.freshness}>
      <span className={styles.factLabel}>{t("capabilities.contract.freshness")}</span>{" "}
      <strong>
        {freshness.ageSeconds == null
          ? t("capabilities.freshness.unknown")
          : span(freshness.ageSeconds, t)}
      </strong>{" "}
      <span className={styles.muted}>
        {t("capabilities.freshness.target", { target: span(freshness.targetSeconds, t) })}
      </span>{" "}
      {freshness.status === "late" ? (
        <Warning>{t("capabilities.freshness.late")}</Warning>
      ) : freshness.status === "within" ? (
        <span className={styles.ok}>{t("capabilities.freshness.within")}</span>
      ) : null}
      {(freshness.lateSourceIds ?? []).length > 0 ? (
        <span className={styles.small}>
          {" "}
          {t("capabilities.freshness.worst", {
            sources: (freshness.lateSourceIds ?? []).join(", "),
          })}
        </span>
      ) : null}
    </p>
  );
}

function DatasetCard({
  dataset,
  freshness,
}: {
  dataset: DatasetSchema;
  freshness: DatasetFreshness | undefined;
}) {
  const t = useT();
  const kinds = dataset.entityKinds ?? [];
  return (
    <article className={styles.dataset} aria-labelledby={`dataset-${dataset.name}`}>
      <h3 id={`dataset-${dataset.name}`} className={styles.datasetName}>
        <span className={styles.goldSquare} aria-hidden="true" />
        <span className={styles.mono}>{dataset.name}</span>
      </h3>
      <p className={styles.small}>{dataset.description}</p>
      <FreshnessLine freshness={freshness} />
      <DataTable
        label={t("capabilities.contract.fieldsOf", { dataset: dataset.name })}
        density="tight"
      >
        <thead>
          <tr>
            <th scope="col">{t("capabilities.contract.field")}</th>
            <th scope="col">{t("capabilities.contract.type")}</th>
            <th scope="col">{t("capabilities.contract.classification")}</th>
          </tr>
        </thead>
        <tbody>
          {dataset.fields.map((field) => (
            <tr key={field.name}>
              <td className={styles.mono}>{field.name}</td>
              <td className={styles.mono}>{field.type}</td>
              <td>
                <Classification value={field.classification.classification} />
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      {kinds.length > 0 ? (
        <p className={styles.small}>
          {t("capabilities.contract.entities", { kinds: kinds.join(", ") })}
        </p>
      ) : null}
    </article>
  );
}

function Contract({ page }: { page: CapabilityPageData }) {
  const t = useT();
  const contract = page.contract;
  if (contract == null) return null;
  const freshness = new Map((page.freshness ?? []).map((f) => [f.dataset, f]));
  return (
    <Window
      id="capability.contract"
      title={t("capabilities.contract.title")}
      icon="summary"
      note={t("capabilities.contract.note")}
    >
      {contract.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.contract.none")}</p>
      ) : (
        <div className={styles.datasets}>
          {contract.map((dataset) => (
            <DatasetCard
              key={dataset.name}
              dataset={dataset}
              freshness={freshness.get(dataset.name)}
            />
          ))}
        </div>
      )}
      <p className={styles.footnote}>{t("capabilities.contract.footnote")}</p>
    </Window>
  );
}

function SourceHealth({ card }: { card: BronzeCard }) {
  const t = useT();
  if (card.stopped === true) return <Warning>{t("capabilities.stopped")}</Warning>;
  if (card.health == null) return null;
  if (card.health === "ok") return <span className={styles.ok}>{t("capabilities.source.ok")}</span>;
  return <Warning>{t(`capabilities.source.${card.health}`)}</Warning>;
}

function VolumeGrid({ card }: { card: BronzeCard }) {
  const t = useT();
  const locale = useLocale();
  const volume = card.volume ?? [];
  if (volume.length === 0) return null;
  return (
    <ol
      className={styles.volume}
      aria-label={t("capabilities.bronze.volume", { product: card.product })}
    >
      {volume.map((day) => (
        <li
          key={day.day}
          className={styles.volumeDay}
          data-partial={day.partial === true || undefined}
          data-dropped={day.budgetDropped === true || undefined}
          title={dayLabel(day.day, locale)}
        >
          <span className={visuallyHidden}>{dayLabel(day.day, locale)}: </span>
          {compactCount(day.items, locale)}
          {day.budgetDropped === true ? (
            <>
              <span aria-hidden="true">▲</span>
              <span className={visuallyHidden}> {t("capabilities.bronze.dropped")}</span>
            </>
          ) : null}
          {day.partial === true ? (
            <span className={visuallyHidden}> {t("capabilities.bronze.partial")}</span>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

function BronzeCardView({ card, capability }: { card: BronzeCard; capability: CapabilityName }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  const foreign = card.homeCapability !== capability;
  const late =
    card.lagSeconds != null &&
    card.lagTargetSeconds != null &&
    card.lagSeconds > card.lagTargetSeconds;
  return (
    <article
      id={sourceCardId(card.sourceId)}
      tabIndex={-1}
      className={styles.card}
      data-foreign={foreign || undefined}
      data-degraded={
        (card.health != null && card.health !== "ok") || card.stopped === true || undefined
      }
      aria-label={card.product}
    >
      <div className={styles.cardHead}>
        <strong>{card.product}</strong>
        {foreign ? (
          <Chip>{t(`capability.${card.homeCapability}`)}</Chip>
        ) : (
          <SourceHealth card={card} />
        )}
      </div>
      {foreign ? (
        <p className={styles.small}>
          {t("capabilities.bronze.home")}{" "}
          {card.intake == null ? (
            <span className={styles.mono}>{card.sourceId}</span>
          ) : (
            <NotebookLink id={card.intake.id} />
          )}{" "}
          {t("capabilities.bronze.runsIn", { capability: t(`capability.${card.homeCapability}`) })}
        </p>
      ) : (
        <>
          <p className={`${styles.mono} ${styles.small}`}>
            {card.lastItemAt == null
              ? t("capabilities.bronze.noItem")
              : t("capabilities.bronze.lastItem", {
                  time: utcTime(card.lastItemAt, locale, now, true),
                })}
            {card.lagSeconds == null
              ? null
              : ` · ${t("capabilities.bronze.lag", { lag: span(card.lagSeconds, t) })}`}
          </p>
          {late ? (
            <p className={styles.small}>
              <Warning>
                {t("capabilities.bronze.lagOver", {
                  target: span(card.lagTargetSeconds ?? 0, t),
                })}
              </Warning>
            </p>
          ) : null}
          <VolumeGrid card={card} />
          {card.intake == null ? null : (
            <p className={styles.small}>
              <NotebookLine
                notebook={card.intake}
                extra={
                  <span className={styles.muted}>
                    {card.intake.everySeconds == null
                      ? t("capabilities.bronze.scheduled")
                      : t("capabilities.bronze.every", {
                          every: span(card.intake.everySeconds, t),
                        })}
                  </span>
                }
              />
            </p>
          )}
          {card.requests == null ? null : (
            <p className={styles.small}>
              <NotebookLine
                notebook={card.requests}
                extra={
                  <span className={styles.muted}>
                    {t("capabilities.bronze.onDemand", { count: card.requests.queryKinds ?? 0 })}
                  </span>
                }
              />
            </p>
          )}
        </>
      )}
    </article>
  );
}

function SilverCardView({ card }: { card: SilverCard }) {
  const t = useT();
  const locale = useLocale();
  const n = (value: number | null | undefined) =>
    value == null ? t("capabilities.none") : count(value, locale);
  return (
    <article className={styles.card} aria-label={card.notebook.id}>
      <p>
        <NotebookLine notebook={card.notebook} />
      </p>
      <p className={`${styles.mono} ${styles.small}`}>
        {t("capabilities.silver.counts", {
          in: n(card.itemsIn),
          out: n(card.recordsOut),
          rejected: n(card.rejected),
        })}
      </p>
    </article>
  );
}

function GoldColumn({ gold }: { gold: GoldCard | null | undefined }) {
  const t = useT();
  const locale = useLocale();
  if (gold == null) return <p className={styles.muted}>{t("capabilities.gold.none")}</p>;
  const emitted = gold.emitted ?? [];
  const consumers = gold.consumers ?? [];
  const readBy = gold.readBy ?? [];
  return (
    <div className={styles.goldCard}>
      {gold.notebook == null ? (
        <p className={styles.muted}>{t("capabilities.gold.noNotebook")}</p>
      ) : (
        <p>
          <NotebookLine notebook={gold.notebook} />
        </p>
      )}
      <p className={styles.small}>{t("capabilities.gold.intro")}</p>
      <h4 className={styles.miniHeading}>{t("capabilities.gold.emitted")}</h4>
      <dl className={styles.counts}>
        {emitted.map((item) => (
          <div key={item.dataset}>
            <dt className={styles.mono}>{item.dataset}</dt>
            <dd className={styles.mono}>{count(item.records, locale)}</dd>
          </div>
        ))}
        <div>
          <dt>{t("capabilities.gold.rejected")}</dt>
          <dd className={styles.mono}>{count(gold.rejectedByContract ?? 0, locale)}</dd>
        </div>
      </dl>
      {consumers.length > 0 ? (
        <>
          <h4 className={styles.miniHeading}>{t("capabilities.gold.code")}</h4>
          <ol className={styles.consumers}>
            {consumers.map((consumer) => (
              <li key={consumer} className={styles.mono}>
                {consumer}
              </li>
            ))}
          </ol>
        </>
      ) : null}
      {gold.workItems == null ? null : (
        <p className={styles.small}>
          {t("capabilities.gold.workItems", { count: gold.workItems })}
        </p>
      )}
      {readBy.length > 0 ? (
        <>
          <h4 className={styles.miniHeading}>{t("capabilities.gold.readBy")}</h4>
          <ul className={styles.plainList}>
            {readBy.map((ref) => (
              <li key={ref.id}>
                <NotebookLine notebook={ref} />
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

function Pipeline({ page, capability }: { page: CapabilityPageData; capability: CapabilityName }) {
  const t = useT();
  const pipeline = page.pipeline;
  if (pipeline == null) return null;
  const bronze = pipeline.bronze ?? [];
  const silver = pipeline.silver ?? [];
  return (
    <Window
      id="capability.pipeline"
      title={t("capabilities.pipeline.title")}
      icon="layers"
      note={t("capabilities.pipeline.note", { hours: pipeline.windowHours ?? 24 })}
      initiallyActive
    >
      <div className={styles.pipeline}>
        <section className={styles.column} aria-labelledby="pipeline-bronze">
          <h3 id="pipeline-bronze" className={styles.columnHeading}>
            <Layer layer="bronze" bare />
          </h3>
          <p className={styles.small}>{t("capabilities.pipeline.bronzeIntro")}</p>
          {bronze.length === 0 ? (
            <p className={styles.muted}>{t("capabilities.pipeline.noSources")}</p>
          ) : (
            bronze.map((card) => (
              <BronzeCardView key={card.sourceId} card={card} capability={capability} />
            ))
          )}
        </section>
        <section className={styles.column} aria-labelledby="pipeline-silver">
          <h3 id="pipeline-silver" className={styles.columnHeading}>
            <Layer layer="silver" bare />
          </h3>
          <p className={styles.small}>{t("capabilities.pipeline.silverIntro")}</p>
          {silver.length === 0 ? (
            <p className={styles.muted}>{t("capabilities.pipeline.noSilver")}</p>
          ) : (
            silver.map((card) => <SilverCardView key={card.notebook.id} card={card} />)
          )}
        </section>
        <section className={styles.column} aria-labelledby="pipeline-gold">
          <h3 id="pipeline-gold" className={styles.columnHeading}>
            <Layer layer="gold" bare />
          </h3>
          <p className={styles.small}>{t("capabilities.pipeline.goldIntro")}</p>
          <GoldColumn gold={pipeline.gold} />
        </section>
      </div>
    </Window>
  );
}

function CanaryState({ state }: { state: DecideEntry["canary"] }) {
  const t = useT();
  if (state === "passing")
    return <span className={styles.ok}>{t("capabilities.canary.passing")}</span>;
  if (state === "failing") return <Warning>{t("capabilities.canary.failing")}</Warning>;
  return <span className={styles.muted}>{t("capabilities.canary.unknown")}</span>;
}

function Decide({ page }: { page: CapabilityPageData }) {
  const t = useT();
  const locale = useLocale();
  const decide = page.decide;
  if (decide == null) return null;
  return (
    <Window
      id="capability.decide"
      title={t("capabilities.decide.title")}
      icon="decide"
      note={t("capabilities.decide.note")}
    >
      {decide.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.decide.none")}</p>
      ) : (
        <ul className={styles.decideList}>
          {decide.map((entry) => (
            <li key={entry.status.point} className={styles.decide}>
              <p>
                {entry.notebook == null ? (
                  <span className={styles.mono}>{entry.status.point}</span>
                ) : (
                  <NotebookLine
                    notebook={entry.notebook}
                    {...(entry.status.flowId == null
                      ? {}
                      : { search: { flow: entry.status.flowId } })}
                  />
                )}{" "}
                <CanaryState state={entry.canary} />
                {entry.status.degraded === true ? (
                  <>
                    {" "}
                    <Warning>{t("capabilities.decide.degraded")}</Warning>
                  </>
                ) : null}
              </p>
              <p className={styles.small}>
                {t("capabilities.decide.point", {
                  name: entry.status.simpleName,
                  point: entry.status.point,
                })}{" "}
                {t(`capabilities.decide.fallback.${entry.status.fallback}`)}
              </p>
              <p className={`${styles.small} ${styles.mono}`}>
                {t("capabilities.decide.counts", {
                  inputs: count(entry.inputs ?? 0, locale),
                  decided: count(entry.decided ?? 0, locale),
                  fallbacks: count(entry.fallbacks ?? 0, locale),
                })}
              </p>
            </li>
          ))}
        </ul>
      )}
    </Window>
  );
}

const RISK_LEVEL = { low: "low", medium: "medium", high: "high", critical: "critical" } as const;

function Act({ page }: { page: CapabilityPageData }) {
  const t = useT();
  const act = page.act;
  if (act == null) return null;
  return (
    <Window
      id="capability.act"
      title={t("capabilities.act.title")}
      icon="steps"
      note={t("capabilities.act.note")}
    >
      {act.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.act.none")}</p>
      ) : (
        <DataTable label={t("capabilities.act.caption")} stack>
          <thead>
            <tr>
              <th scope="col">{t("capabilities.act.kind")}</th>
              <th scope="col">{t("capabilities.act.notebook")}</th>
              <th scope="col">{t("capabilities.act.risk")}</th>
              <th scope="col">{t("capabilities.act.dryRun")}</th>
              <th scope="col">{t("capabilities.act.blastRadius")}</th>
              <th scope="col">{t("capabilities.act.version")}</th>
            </tr>
          </thead>
          <tbody>
            {act.map((entry: ActEntry) => (
              <tr key={`${entry.sourceId}-${entry.actionId}`}>
                <td data-label={t("capabilities.act.kind")} className={styles.mono}>
                  {entry.actionId}
                  <span className={styles.small}> · {entry.sourceId}</span>
                </td>
                <td data-label={t("capabilities.act.notebook")}>
                  {entry.notebook == null ? (
                    <span className={styles.muted}>{t("capabilities.none")}</span>
                  ) : (
                    <NotebookLink
                      id={entry.notebook.id}
                      search={{ connector: entry.sourceId, action: entry.actionId }}
                    />
                  )}
                </td>
                <td data-label={t("capabilities.act.risk")}>
                  <Severity
                    level={RISK_LEVEL[entry.riskClass]}
                    label={t(`capabilities.risk.${entry.riskClass}`)}
                  />
                </td>
                <td data-label={t("capabilities.act.dryRun")}>
                  {(entry.dryRunModes ?? []).length === 0
                    ? t("capabilities.act.noDryRun")
                    : (entry.dryRunModes ?? [])
                        .map((mode) => t(`capabilities.dryRun.${mode}`))
                        .join(", ")}
                </td>
                <td data-label={t("capabilities.act.blastRadius")}>
                  {entry.blastRadiusCeiling == null
                    ? t("capabilities.act.noCeiling")
                    : t("capabilities.act.ceiling", { count: entry.blastRadiusCeiling })}
                  {entry.timeoutSeconds == null
                    ? null
                    : ` · ${t("capabilities.act.timeout", { timeout: span(entry.timeoutSeconds, t) })}`}
                </td>
                <td data-label={t("capabilities.act.version")}>
                  {entry.notebook == null ? null : (
                    <VersionChips
                      prod={entry.notebook.prodVersion}
                      test={entry.notebook.testVersion}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      )}
      <p className={styles.footnote}>{t("capabilities.act.footnote")}</p>
    </Window>
  );
}

function ConnectionRow({ capability, sourceId }: { capability: CapabilityName; sourceId: string }) {
  const t = useT();
  const connection = useQuery({ ...connectionQueryOptions(capability, sourceId), retry: false });
  if (connection.isPending) {
    return (
      <tr>
        <td className={styles.mono}>{sourceId}</td>
        <td colSpan={4}>
          <Loading />
        </td>
      </tr>
    );
  }
  if (connection.isError) {
    return (
      <tr>
        <td className={styles.mono}>{sourceId}</td>
        <td colSpan={4}>
          <ErrorNotice error={connection.error} />
        </td>
      </tr>
    );
  }
  const data = connection.data;
  return (
    <tr>
      <td data-label={t("capabilities.connection.product")}>
        <span className={styles.stack}>
          <span>{data.product}</span>
          <span className={`${styles.mono} ${styles.small}`}>{data.sourceId}</span>
        </span>
      </td>
      <td data-label={t("capabilities.connection.baseUrl")} className={styles.mono}>
        {data.baseUrl ?? t("capabilities.connection.notConfigured")}
      </td>
      <td data-label={t("capabilities.connection.egress")}>
        <span className={styles.stack}>
          {(data.egress ?? []).map((entry) => (
            <span key={entry} className={styles.mono}>
              {entry}
            </span>
          ))}
          <span className={styles.small}>
            {data.tls ? t("capabilities.connection.tls") : t("capabilities.connection.noTls")}
          </span>
        </span>
      </td>
      <td data-label={t("capabilities.connection.slots")}>
        <span className={styles.stack}>
          {(data.slots ?? []).map((slot) => (
            <span key={slot.slot} className={styles.mono}>
              {slot.slot}{" "}
              <span className={styles.small}>
                {slot.configured
                  ? t("capabilities.connection.mapped")
                  : t("capabilities.connection.unmapped")}
              </span>
            </span>
          ))}
        </span>
      </td>
      <td data-label={t("capabilities.connection.state")}>
        {data.stopped === true ? (
          <Warning>{t("capabilities.stopped")}</Warning>
        ) : data.enabled ? (
          <span className={styles.ok}>{t("capabilities.connection.enabled")}</span>
        ) : (
          <span className={styles.muted}>{t("capabilities.connection.disabled")}</span>
        )}
      </td>
    </tr>
  );
}

function Connection({
  page,
  capability,
  access,
}: {
  page: CapabilityPageData;
  capability: CapabilityName;
  access: CapabilityAccess;
}) {
  const t = useT();
  const sources = page.summary.sourceIds ?? [];
  if (!access.connection || sources.length === 0) return null;
  return (
    <Window
      id="capability.connection"
      title={t("capabilities.connection.title")}
      icon="plug"
      note={t("capabilities.connection.note")}
    >
      <p className={styles.notice}>{t("capabilities.connection.intro")}</p>
      <DataTable label={t("capabilities.connection.caption")} stack>
        <thead>
          <tr>
            <th scope="col">{t("capabilities.connection.product")}</th>
            <th scope="col">{t("capabilities.connection.baseUrl")}</th>
            <th scope="col">{t("capabilities.connection.egress")}</th>
            <th scope="col">{t("capabilities.connection.slots")}</th>
            <th scope="col">{t("capabilities.connection.state")}</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((sourceId) => (
            <ConnectionRow key={sourceId} capability={capability} sourceId={sourceId} />
          ))}
        </tbody>
      </DataTable>
      <p className={styles.footnote}>{t("capabilities.connection.footnote")}</p>
    </Window>
  );
}

function Header({
  page,
  capability,
  access,
}: {
  page: CapabilityPageData;
  capability: CapabilityName;
  access: CapabilityAccess;
}) {
  const t = useT();
  const products = useProducts(access.read);
  const summary = page.summary;
  const teams = summary.teamIds ?? [];
  const sources = [...(summary.sourceIds ?? []), ...(summary.inputSourceIds ?? [])];
  const prod = summary.notebooksInProd ?? 0;
  const newer = summary.notebooksNewerInTest ?? 0;
  const steps = Object.entries(page.stepProviders ?? {});
  const name = (id: string) =>
    id === "builtin" ? t("capabilities.steps.builtin") : (products.get(id) ?? id);
  return (
    <PageHeader
      breadcrumbs={[
        { label: t("shell.nav.platform") },
        { label: t("capabilities.title"), href: capabilityRoutePaths.list },
        { label: t(`capability.${capability}`), href: capabilityHref(capability) },
      ]}
      chips={
        <>
          {teams.length > 0 ? (
            <Chip>{t("capabilities.page.teams", { teams: teams.join(", ") })}</Chip>
          ) : null}
          {summary.health === "ok" ? (
            <span className={styles.ok}>{t("capabilities.health.ok")}</span>
          ) : summary.health === "no_datasets" ? (
            <span className={styles.none}>{t("capabilities.health.no_datasets")}</span>
          ) : (
            <Warning>{t(`capabilities.health.${summary.health}`)}</Warning>
          )}
          {summary.freshness?.status === "late" ? (
            <span className={styles.small}>
              {t("capabilities.page.late", {
                dataset: summary.freshness.dataset,
                by: span(
                  Math.max(
                    0,
                    (summary.freshness.ageSeconds ?? 0) - summary.freshness.targetSeconds,
                  ),
                  t,
                ),
                sources: (summary.freshness.lateSourceIds ?? []).join(", "),
              })}
            </span>
          ) : null}
          <Chip>{t("capabilities.page.products", { count: sources.length })}</Chip>
          <Chip>
            {newer > 0
              ? t("capabilities.page.notebooksNewer", { count: prod, newer })
              : t("capabilities.page.notebooks", { count: prod })}
          </Chip>
          <span className={`${styles.mono} ${styles.small}`}>
            {page.repositoryPath}
            {page.headCommitSha == null ? null : ` · ${shortSha(page.headCommitSha)}`}
          </span>
          {page.switch.mode === "gold" ? (
            <Chip tone="accent">
              {t("capabilities.page.onGold", { version: page.switch.goldVersion ?? 0 })}
            </Chip>
          ) : null}
        </>
      }
      title={t(`capability.${capability}`)}
      actions={access.manage ? <SyncButton /> : undefined}
      description={
        steps.length === 0
          ? undefined
          : t("capabilities.page.steps", {
              steps: steps
                .map(([step, provider]) =>
                  t(`capabilities.steps.${step}`, { provider: name(provider) }),
                )
                .join(" · "),
            })
      }
    />
  );
}

/** A link to `#source-<id>` (the home page's "needs attention") focuses that Bronze card. */
function useFocusLinkedCard(ready: boolean) {
  const hash = useLocation({ select: (location) => location.hash });
  useEffect(() => {
    if (!ready || !hash.startsWith("source-")) return;
    document.getElementById(hash)?.focus();
  }, [ready, hash]);
}

function Detail({ capability, access }: { capability: CapabilityName; access: CapabilityAccess }) {
  const page = useQuery(capabilityQueryOptions(capability));
  useFocusLinkedCard(page.isSuccess);
  if (page.isPending) return <Loading />;
  if (page.isError) return <ErrorNotice error={page.error} />;
  return (
    <>
      <Header page={page.data} capability={capability} access={access} />
      <Owner page={page.data} capability={capability} />
      <Contract page={page.data} />
      <Pipeline page={page.data} capability={capability} />
      <Decide page={page.data} />
      <Act page={page.data} />
      <Connection page={page.data} capability={capability} access={access} />
    </>
  );
}

/**
 * One capability (NB-070, ADR 0021 section 8, mockup screen 6): the owner team (FT-011),
 * the data contract, then the pipeline in three columns literally headed Bronze, Silver
 * and Gold, Decide, Act, and the Connection for platform admins. A part the API leaves out (`null`, the
 * caller could not read the page it replaces) is not shown. Every notebook name opens its
 * notebook page.
 */
export function CapabilityPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const capability = capabilityOf(params.capability);
  return (
    <div className={styles.page}>
      <AccessGate>
        {(access) =>
          capability === undefined ? (
            <>
              <PageHeader title={t("capabilities.title")} />
              <p role="alert" className={styles.notice}>
                {t("capabilities.error.notFound")}
              </p>
            </>
          ) : (
            <Detail capability={capability} access={access} />
          )
        }
      </AccessGate>
    </div>
  );
}

/** For the notebook page: the capability's act entry of an Act notebook. */
export function actEntryOf(page: CapabilityPageData | undefined, notebookId: string) {
  return page?.act?.find((entry) => entry.notebook?.id === notebookId);
}
