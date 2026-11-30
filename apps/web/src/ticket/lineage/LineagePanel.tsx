import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { EntityKind } from "@vibesoar/contracts-ts";
import { useId, useState, type ReactNode } from "react";

import { EntityLink, isEntityId } from "../../entities";
import { DateTime } from "../../findings/shared";
import { knownRoles } from "../../home/policy";
import { useT } from "../../i18n";
import { ApiError } from "../../shell/api";
import { routePaths } from "../../shell/paths";
import { Button, Window } from "../../ui";
import { CidPlaceholder } from "../format";
import { isMasked } from "../masked";
import styles from "../TicketPage.module.css";
import {
  lineageQueryOptions,
  SIGNAL_ID_RE,
  type BronzeLineage,
  type Lineage,
  type LineageDecision,
  type LineageSignal,
} from "./api";
import css from "./Lineage.module.css";
import { RawItemDialog } from "./RawItemDialog";

/** `bronze.raw_read` (LAYERS L7): only these roles, and never next to an excluded one. */
const RAW_READERS: ReadonlySet<string> = new Set(["analyst_l2", "incident_responder"]);
const RAW_EXCLUDED: ReadonlySet<string> = new Set(["platform_admin", "auditor"]);

/** Whether the caller's roles allow the raw view at all; the API decides per item. */
export function mayOpenRaw(roles: readonly string[] | undefined): boolean {
  if (roles === undefined) return false;
  const known = knownRoles(roles);
  return known.some((role) => RAW_READERS.has(role)) && !known.some((r) => RAW_EXCLUDED.has(r));
}

/** The raw button of a signal: the API's `rawViewable`, the caller's roles, a valid id. */
export function rawButtonShown(signal: LineageSignal, roles: readonly string[] | undefined) {
  return (
    signal.rawViewable === true &&
    signal.bronze.item != null &&
    mayOpenRaw(roles) &&
    SIGNAL_ID_RE.test(signal.signalId)
  );
}

const TICKET_ID_RE = /^[A-Z]{2,4}-[A-Z]{3}-[0-9]{1,12}$/;
const ENTITY_KINDS: ReadonlySet<string> = new Set(Object.values(EntityKind));

export type RefTarget =
  { kind: "ticket"; ticketId: string } | { kind: "entity"; entityId: string } | { kind: "text" };

/**
 * Where an input ref may lead (ADR 0019 section 4: "as links where the reader may follow
 * them"): a work item to its page, an entity of a known kind to the entity drawer, which
 * asks the API again under the reader's rights. Signals, connectors and anything else stay
 * text. Ids are checked before they become links (GP-013 rule).
 */
export function refTarget(ref: string): RefTarget {
  const colon = ref.indexOf(":");
  const kind = ref.slice(0, colon);
  const key = ref.slice(colon + 1);
  if (kind === "ticket" && TICKET_ID_RE.test(key)) return { kind: "ticket", ticketId: key };
  if (ENTITY_KINDS.has(kind) && isEntityId(ref)) return { kind: "entity", entityId: ref };
  return { kind: "text" };
}

function shortId(id: string): string {
  return id.slice(0, 8);
}

type LineageMaskedField = NonNullable<Lineage["maskedFields"]>[number];

/**
 * A time of the lineage, or the CID placeholder where the work item masks its dates and the
 * lineage's `maskedFields` names the field (AN-107). Decided from that list only.
 */
function LineageTime({
  lineage,
  field,
  iso,
}: {
  lineage: Lineage;
  field: LineageMaskedField;
  iso: string | null | undefined;
}) {
  if (isMasked(lineage, field)) return <CidPlaceholder />;
  return <DateTime iso={iso} />;
}

function BronzeState({
  lineage,
  bronze,
  list,
}: {
  lineage: Lineage;
  bronze: BronzeLineage;
  list: "signals" | "alerts";
}) {
  const t = useT();
  const untilWithheld = isMasked(lineage, `${list}.bronze.retainedUntil`);
  const heldWithheld =
    bronze.state === "retained" && isMasked(lineage, `${list}.bronze.item.heldAt`);
  return (
    <>
      {t(`ticket.lineage.bronze.${bronze.state}`)}
      {bronze.retainedUntil == null && !untilWithheld ? null : (
        <span className={styles.muted}>
          {" "}
          {t("ticket.lineage.bronze.until")}{" "}
          <LineageTime
            lineage={lineage}
            field={`${list}.bronze.retainedUntil`}
            iso={bronze.retainedUntil}
          />
        </span>
      )}
      {bronze.item?.heldAt == null && !heldWithheld ? null : (
        <span className={styles.muted}>
          {" "}
          {t("ticket.lineage.bronze.heldAt")}{" "}
          <LineageTime
            lineage={lineage}
            field={`${list}.bronze.item.heldAt`}
            iso={bronze.item?.heldAt}
          />
        </span>
      )}
      {bronze.item?.payloadDropped == null ? null : (
        <span className={styles.muted}> {t("ticket.lineage.bronze.dropped")}</span>
      )}
    </>
  );
}

function Version({
  flowId,
  version,
}: {
  flowId: string | null | undefined;
  version: number | null | undefined;
}) {
  const t = useT();
  if (flowId == null || version == null) return <>{t("ticket.lineage.builtin")}</>;
  return (
    <span className={styles.mono}>
      {flowId} {t("ticket.lineage.version", { version })}
    </span>
  );
}

function Table({ caption, children }: { caption: string; children: ReactNode }) {
  const id = useId();
  return (
    <div className={styles.tableScroll} role="region" aria-labelledby={id} tabIndex={0}>
      <table className={styles.table}>
        <caption id={id} className={styles.caption}>
          {caption}
        </caption>
        {children}
      </table>
    </div>
  );
}

function Signals({
  lineage,
  roles,
  onOpen,
}: {
  lineage: Lineage;
  roles: readonly string[] | undefined;
  onOpen: (signalId: string) => void;
}) {
  const t = useT();
  const signals = lineage.signals ?? [];
  if (signals.length === 0)
    return <p className={styles.muted}>{t("ticket.lineage.signals.none")}</p>;
  return (
    <Table caption={t("ticket.lineage.signals.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("ticket.lineage.signals.signal")}</th>
          <th scope="col">{t("ticket.lineage.signals.source")}</th>
          <th scope="col">{t("ticket.lineage.signals.bronze")}</th>
          <th scope="col">{t("ticket.lineage.signals.connector")}</th>
          <th scope="col">{t("ticket.lineage.signals.flow")}</th>
          <th scope="col">{t("ticket.lineage.signals.times")}</th>
          <th scope="col">{t("ticket.lineage.signals.raw")}</th>
        </tr>
      </thead>
      <tbody>
        {signals.map((signal) => {
          const item = signal.bronze.item;
          return (
            <tr key={signal.signalId} data-signal={signal.signalId}>
              <th scope="row">
                <code className={styles.mono} title={signal.signalId}>
                  {shortId(signal.signalId)}
                </code>
              </th>
              <td className={styles.mono}>{signal.sourceId}</td>
              <td>
                <BronzeState lineage={lineage} bronze={signal.bronze} list="signals" />
              </td>
              <td>
                {item == null ? (
                  t("ticket.lineage.none")
                ) : (
                  <span className={styles.mono}>
                    {item.connectorVersion == null
                      ? t("ticket.lineage.connectorCode")
                      : t("ticket.lineage.version", { version: item.connectorVersion })}
                    {item.requestName == null ? "" : ` · ${item.requestName}`}
                  </span>
                )}
              </td>
              <td>
                <Version flowId={signal.flowId} version={signal.flowVersion} />
                {signal.reprocessed === true ? (
                  <span className={css.late} title={t("ticket.lineage.lateHint")}>
                    {t("ticket.lineage.late")}
                  </span>
                ) : null}
              </td>
              <td>
                {t("ticket.lineage.received")}{" "}
                <LineageTime lineage={lineage} field="signals.receivedAt" iso={signal.receivedAt} />
                <br />
                {t("ticket.lineage.observed")}{" "}
                <LineageTime lineage={lineage} field="signals.observedAt" iso={signal.observedAt} />
              </td>
              <td>
                {rawButtonShown(signal, roles) ? (
                  <Button
                    size="small"
                    aria-label={t("ticket.lineage.raw.openLabel", { id: shortId(signal.signalId) })}
                    onClick={() => onOpen(signal.signalId)}
                  >
                    {t("ticket.lineage.raw.open")}
                  </Button>
                ) : null}
              </td>
            </tr>
          );
        })}
      </tbody>
    </Table>
  );
}

function Alerts({ lineage }: { lineage: Lineage }) {
  const t = useT();
  const alerts = lineage.alerts ?? [];
  if (alerts.length === 0) return null;
  return (
    <Table caption={t("ticket.lineage.alerts.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("ticket.lineage.alerts.key")}</th>
          <th scope="col">{t("ticket.lineage.alerts.attached")}</th>
          <th scope="col">{t("ticket.lineage.signals.bronze")}</th>
        </tr>
      </thead>
      <tbody>
        {alerts.map((alert) => (
          <tr key={`${alert.alertKey}-${alert.eventId}`}>
            <th scope="row" className={styles.mono}>
              {alert.alertKey}
            </th>
            <td>
              <LineageTime lineage={lineage} field="alerts.attachedAt" iso={alert.attachedAt} />
            </td>
            <td>
              <BronzeState lineage={lineage} bronze={alert.bronze} list="alerts" />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function InputRefs({ decision }: { decision: LineageDecision }) {
  const t = useT();
  const refs = decision.inputRefs ?? [];
  if (refs.length === 0) return <>{t("ticket.lineage.decisions.noInputs")}</>;
  return (
    <ul className={css.refs} aria-label={t("ticket.lineage.decisions.inputs")}>
      {refs.map((ref) => {
        const target = refTarget(ref);
        return (
          <li key={ref}>
            {target.kind === "ticket" ? (
              <Link to={routePaths.ticket} params={{ ticketId: target.ticketId }}>
                {ref}
              </Link>
            ) : target.kind === "entity" ? (
              <EntityLink entityId={target.entityId}>{ref}</EntityLink>
            ) : (
              ref
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Decisions({ lineage }: { lineage: Lineage }) {
  const t = useT();
  const decisions = lineage.decisions ?? [];
  if (decisions.length === 0) return null;
  return (
    <Table caption={t("ticket.lineage.decisions.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("ticket.lineage.decisions.point")}</th>
          <th scope="col">{t("ticket.lineage.decisions.status")}</th>
          <th scope="col">{t("ticket.lineage.decisions.by")}</th>
          <th scope="col">{t("ticket.lineage.decisions.at")}</th>
          <th scope="col">{t("ticket.lineage.decisions.inputs")}</th>
        </tr>
      </thead>
      <tbody>
        {decisions.map((decision) => (
          <tr key={decision.decisionId}>
            <th scope="row">{t(`decisions.point.${decision.point}`)}</th>
            <td>{t(`ticket.lineage.decisionStatus.${decision.status}`)}</td>
            <td>
              <Version flowId={decision.flowId} version={decision.flowVersion} />
              {decision.fallbackReason == null ? null : (
                <span className={styles.muted}>
                  {" "}
                  {t(`ticket.lineage.fallback.${decision.fallbackReason}`)}
                </span>
              )}
            </td>
            <td>
              <LineageTime lineage={lineage} field="decisions.decidedAt" iso={decision.decidedAt} />
            </td>
            <td>
              <InputRefs decision={decision} />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function Context({ lineage }: { lineage: Lineage }) {
  const t = useT();
  const sections = lineage.context ?? [];
  if (sections.length === 0) return null;
  return (
    <Table caption={t("ticket.lineage.context.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("ticket.lineage.context.section")}</th>
          <th scope="col">{t("ticket.lineage.context.status")}</th>
          <th scope="col">{t("ticket.lineage.context.product")}</th>
          <th scope="col">{t("ticket.lineage.context.fetched")}</th>
        </tr>
      </thead>
      <tbody>
        {sections.map((section) => (
          <tr key={section.kind}>
            <th scope="row">{t(`ticket.tab.${section.kind}`)}</th>
            <td>{t(`ticket.sectionStatus.${section.status}`)}</td>
            <td className={styles.mono}>
              {section.source ?? t("ticket.lineage.none")}
              {section.connectorVersion == null
                ? ""
                : ` · ${t("ticket.lineage.version", { version: section.connectorVersion })}`}
            </td>
            <td>
              <LineageTime lineage={lineage} field="context.fetchedAt" iso={section.fetchedAt} />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function LineageBody({
  ticketId,
  roles,
}: {
  ticketId: string;
  roles: readonly string[] | undefined;
}) {
  const t = useT();
  const lineage = useQuery(lineageQueryOptions(ticketId));
  const [raw, setRaw] = useState<string | null>(null);
  if (lineage.isPending) {
    return (
      <p role="status" className={styles.muted}>
        {t("ticket.lineage.loading")}
      </p>
    );
  }
  if (lineage.isError) {
    const hidden =
      lineage.error instanceof ApiError &&
      (lineage.error.status === 403 || lineage.error.status === 404);
    return (
      <div className={styles.notice}>
        <p>{t(hidden ? "ticket.lineage.notAvailable" : "ticket.lineage.error")}</p>
        {hidden ? null : (
          <Button size="small" onClick={() => void lineage.refetch()}>
            {t("ticket.lineage.retry")}
          </Button>
        )}
      </div>
    );
  }
  const data = lineage.data;
  return (
    <>
      <h3 className={css.layerHeading}>
        {t("layers.layer.silver")} · {t("layers.layer.bronze")}
      </h3>
      <Signals lineage={data} roles={roles} onOpen={setRaw} />
      <Alerts lineage={data} />
      <h3 className={css.layerHeading}>{t("layers.layer.gold")}</h3>
      <Decisions lineage={data} />
      <Context lineage={data} />
      {(data.decisions ?? []).length === 0 && (data.context ?? []).length === 0 ? (
        <p className={styles.muted}>{t("ticket.lineage.gold.none")}</p>
      ) : null}
      <p className={styles.muted}>
        {t("ticket.lineage.privacy")} {t("ticket.lineage.generated")}{" "}
        <DateTime iso={data.generatedAt} />
      </p>
      {raw === null ? null : <RawItemDialog signalId={raw} onClose={() => setRaw(null)} />}
    </>
  );
}

/**
 * The Lineage panel of a work item (LY-021, ADR 0019 section 4): every Gold record of the
 * work item down to the Bronze items its signals came from. Signals with their source,
 * connector version, Silver flow version, times, Bronze state and the "late" mark of
 * reprocessing; alerts; decisions with their version or fallback and their input refs;
 * context sections with product, connector version and fetch time. Ids and versions
 * only, never a value the reader could not already see on the work item.
 *
 * The panel loads on demand: reading a `cid` work item's lineage is itself an audited
 * read. The "Raw item" button appears only where the API says the caller may open it
 * (`rawViewable`) and the caller holds a raw-reading role; auditors and platform admins
 * never get it.
 *
 * `roles` are the caller's (from `getMe`), for the raw button only.
 */
export function LineagePanel({
  ticketId,
  roles,
}: {
  ticketId: string;
  roles: readonly string[] | undefined;
}) {
  const t = useT();
  const bodyId = useId();
  const [open, setOpen] = useState(false);
  return (
    <Window
      id="ticket.lineage"
      title={t("ticket.lineage.title")}
      icon="layers"
      actions={
        <Button
          size="small"
          aria-expanded={open}
          aria-controls={open ? bodyId : undefined}
          onClick={() => setOpen(!open)}
        >
          {t(open ? "ticket.lineage.hide" : "ticket.lineage.show")}
        </Button>
      }
    >
      <div className={css.panel} data-lineage="">
        <p className={styles.muted}>{t("ticket.lineage.intro")}</p>
        {open ? (
          <div id={bodyId} className={css.panel}>
            <LineageBody ticketId={ticketId} roles={roles} />
          </div>
        ) : null}
      </div>
    </Window>
  );
}
