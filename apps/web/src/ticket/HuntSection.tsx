import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { useT } from "../i18n";
import type { Translate } from "../i18n";
import { Button, Window } from "../ui";
import { DateTime, EntityLink } from "./format";
import {
  contextEntities,
  huntErrorKey,
  huntRequest,
  huntsApply,
  huntsQueryOptions,
  huntTemplatesQueryOptions,
  mayHunt,
  useRunHunt,
  validEntity,
  WINDOW_DAYS,
  type HuntResult,
  type HuntTemplate,
  type WindowDays,
} from "./hunts";
import { usePeople } from "./people";
import { meQueryOptions } from "./queries";
import type { ContextSection, Ticket } from "./types";
import styles from "./HuntSection.module.css";

/**
 * The hunt section of a work item (LY-032, ADR 0019 section 8): run a named lakehouse
 * template for one entity over a window, and read the hunts already run, newest first.
 * Only for incidents and threat hunts, and only for incident responders and L2 analysts.
 * The form offers the templates the lakehouse connector's active definition holds and the
 * entities of the matching kind the context names; there is no field for SQL (L15).
 */
const KNOWN_TEMPLATES = new Set(["sign_ins_of_user", "proxy_hits_to_ip"]);
const KNOWN_KINDS = new Set(["user", "device", "ip", "domain", "file", "mail", "group"]);

function templateName(t: Translate, templateId: string): string {
  return KNOWN_TEMPLATES.has(templateId) ? t(`ticket.hunt.template.${templateId}`) : templateId;
}

function kindName(t: Translate, kind: string): string {
  return KNOWN_KINDS.has(kind) ? t(`entityKind.${kind}`) : kind;
}

function windowDays(hunt: HuntResult): number {
  const span = Date.parse(hunt.params.until) - Date.parse(hunt.params.since);
  return Math.round(span / 86_400_000);
}

export interface HuntSectionProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
}

export function HuntSection({ ticket, sections }: HuntSectionProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const allowed = huntsApply(ticket) && mayHunt(me.data?.user.roles);
  const templates = useQuery(huntTemplatesQueryOptions(ticket.id, allowed));
  const hunts = useQuery(huntsQueryOptions(ticket.id, allowed));
  if (!allowed) return null;
  return (
    <Window id="ticket.hunts" title={t("ticket.hunt.title")} icon="code">
      <p className={styles.muted}>{t("ticket.hunt.intro")}</p>
      {templates.isPending ? <p className={styles.muted}>{t("ticket.hunt.loading")}</p> : null}
      {templates.isError ? (
        <p className={styles.errorText}>{t("ticket.hunt.templatesFailed")}</p>
      ) : null}
      {templates.isSuccess && templates.data.length === 0 ? (
        <p className={styles.muted}>{t("ticket.hunt.noTemplates")}</p>
      ) : null}
      {templates.isSuccess && templates.data.length > 0 ? (
        <HuntForm ticketId={ticket.id} templates={templates.data} sections={sections} />
      ) : null}
      {hunts.isError ? <p className={styles.errorText}>{t("ticket.hunt.listFailed")}</p> : null}
      {hunts.isSuccess && hunts.data.length === 0 ? (
        <p className={styles.muted}>{t("ticket.hunt.none")}</p>
      ) : null}
      {hunts.isSuccess && hunts.data.length > 0 ? (
        <ol className={styles.hunts} aria-label={t("ticket.hunt.listLabel", { id: ticket.id })}>
          {hunts.data.map((hunt) => (
            <li key={hunt.id}>
              <HuntCard hunt={hunt} ticket={ticket} />
            </li>
          ))}
        </ol>
      ) : null}
    </Window>
  );
}

function HuntForm({
  ticketId,
  templates,
  sections,
}: {
  ticketId: string;
  templates: readonly HuntTemplate[];
  sections: readonly ContextSection[] | undefined;
}) {
  const t = useT();
  const run = useRunHunt(ticketId);
  const ids = { template: useId(), entity: useId(), window: useId(), list: useId() };
  const [templateKey, setTemplateKey] = useState(0);
  const template = templates[templateKey] ?? templates[0];
  const kind = template?.entityKind ?? "";
  const suggestions = contextEntities(sections, kind);
  const [entity, setEntity] = useState("");
  const [days, setDays] = useState<WindowDays>(180);
  const [invalid, setInvalid] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (template === undefined || !validEntity(entity.trim(), kind)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    try {
      run.mutate(huntRequest(template, entity.trim(), days, Date.now()));
    } catch (error) {
      run.reset();
      setInvalid(error instanceof Error);
    }
  }

  return (
    <form className={styles.form} onSubmit={submit} noValidate>
      <div className={styles.field}>
        <label htmlFor={ids.template}>{t("ticket.hunt.template")}</label>
        <select
          id={ids.template}
          value={templateKey}
          onChange={(event) => {
            setTemplateKey(Number(event.target.value));
            setEntity("");
            setInvalid(false);
          }}
        >
          {templates.map((item, index) => (
            <option key={`${item.connectorId}/${item.templateId}`} value={index}>
              {templateName(t, item.templateId)}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label htmlFor={ids.entity}>{t("ticket.hunt.entity", { kind: kindName(t, kind) })}</label>
        <input
          id={ids.entity}
          list={ids.list}
          value={entity}
          placeholder={t("ticket.hunt.entityPlaceholder", { kind })}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={invalid}
          aria-describedby={invalid ? `${ids.entity}-error` : undefined}
          onChange={(event) => setEntity(event.target.value)}
        />
        <datalist id={ids.list}>
          {suggestions.map((id) => (
            <option key={id} value={id} />
          ))}
        </datalist>
        {invalid ? (
          <span id={`${ids.entity}-error`} className={styles.errorText}>
            {t("ticket.hunt.entityInvalid", { kind: kindName(t, kind) })}
          </span>
        ) : null}
      </div>
      <div className={styles.field}>
        <label htmlFor={ids.window}>{t("ticket.hunt.window")}</label>
        <select
          id={ids.window}
          value={days}
          onChange={(event) => {
            const chosen = WINDOW_DAYS.find((d) => d === Number(event.target.value));
            if (chosen !== undefined) setDays(chosen);
          }}
        >
          {WINDOW_DAYS.map((d) => (
            <option key={d} value={d}>
              {t("ticket.hunt.days", { count: d })}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" variant="primary" disabled={run.isPending}>
        {run.isPending ? t("ticket.hunt.running") : t("ticket.hunt.run")}
      </Button>
      <span role="status" className={run.isError ? styles.errorText : styles.muted}>
        {run.isError ? t(huntErrorKey(run.error)) : ""}
        {run.isSuccess ? t("ticket.hunt.done", { count: run.data.rows.length }) : ""}
      </span>
    </form>
  );
}

function HuntCard({ hunt, ticket }: { hunt: HuntResult; ticket: Ticket }) {
  const t = useT();
  const people = usePeople(ticket);
  const captionId = useId();
  return (
    <article className={styles.card}>
      <h3 className={styles.cardTitle}>
        {templateName(t, hunt.templateId)}
        {" · "}
        <EntityLink entityId={hunt.params.entityId}>{hunt.params.entityId}</EntityLink>
      </h3>
      <p className={styles.muted}>
        {t("ticket.hunt.meta", {
          days: windowDays(hunt),
          person: people.name(hunt.requestedBy),
          connector: hunt.connectorId,
        })}{" "}
        <DateTime value={hunt.ranAt} />
      </p>
      {hunt.truncated ? <p className={styles.warning}>{t("ticket.hunt.truncated")}</p> : null}
      {hunt.rows.length === 0 ? (
        <p className={styles.muted}>{t("ticket.hunt.noRows")}</p>
      ) : (
        <div className={styles.tableScroll} role="region" aria-labelledby={captionId} tabIndex={0}>
          <table className={styles.table}>
            <caption id={captionId} className={styles.caption}>
              {t("ticket.hunt.rowsCaption", { count: hunt.rows.length })}
            </caption>
            <thead>
              <tr>
                <th scope="col">{t("ticket.hunt.column.entities")}</th>
                <th scope="col">{t("ticket.hunt.column.at")}</th>
                <th scope="col">{t("ticket.hunt.column.count")}</th>
              </tr>
            </thead>
            <tbody>
              {hunt.rows.map((row, index) => (
                <tr key={`${row.at}-${index}`}>
                  <td>
                    {row.entityIds.map((id, position) => (
                      <span key={id}>
                        {position > 0 ? ", " : null}
                        <EntityLink entityId={id}>{id}</EntityLink>
                      </span>
                    ))}
                  </td>
                  <td>
                    <DateTime value={row.at} />
                  </td>
                  <td className={styles.number}>{row.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}
