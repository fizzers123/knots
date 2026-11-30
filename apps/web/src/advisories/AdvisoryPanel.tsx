import { useQuery } from "@tanstack/react-query";
import { schemas, type AdvisoryChild, type Priority } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { EntityLink } from "../entities";
import {
  DateTime,
  fromLocalInputValue,
  Heading,
  LoadError,
  Loading,
  TicketRef,
} from "../findings/shared";
import styles from "../findings/shared.module.css";
import { errorCode, errorStatus, mayWork, type Ticket } from "../findings/sharedApi";
import { useT, type Translate } from "../i18n";
import { bevelRaised, mono } from "../styles/classes";
import { isMasked } from "../ticket/masked";
import { assignmentGroupsQueryOptions, meQueryOptions } from "../ticket/queries";
import { Button, Chip, type ChipTone } from "../ui";
import {
  applicabilityQueryOptions,
  useCheckApplicability,
  useCreateChildren,
  type Applicability,
  type ChildTicket,
} from "./api";

const PRIORITIES: readonly Priority[] = ["low", "medium", "high", "critical"];
const CHILD_TYPES = ["threat_hunt", "vulnerability"] as const;
type ChildType = (typeof CHILD_TYPES)[number];

export function advisoryErrorMessage(error: unknown, t: Translate): string {
  const code = errorCode(error);
  if (code === "advisory_closed") return t("advisories.error.closed");
  if (code === "no_criteria") return t("advisories.error.noCriteria");
  if (code === "advisory_not_applicable") return t("advisories.error.notApplicable");
  if (errorStatus(error) === 503 || code === "connector_unavailable") {
    return t("advisories.error.unavailable");
  }
  if (errorStatus(error) === 422 || code === "validation_failed") {
    return t("advisories.error.invalid");
  }
  if (errorStatus(error) === 403 || code === "forbidden") return t("findings.shared.forbidden");
  return t("findings.shared.failed");
}

function statusTone(status: Applicability["status"]): ChipTone {
  if (status === "applicable") return "danger";
  if (status === "not_applicable") return "success";
  return "warning";
}

/**
 * The advisory view on a SEC-ADV work item: the applicability result (criteria, status,
 * matched services and hosts, message), "Run check", and "Create hunts and
 * vulnerabilities" once the advisory is `applicable` (`409 advisory_not_applicable`).
 */
export function AdvisoryPanel({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const result = useQuery(applicabilityQueryOptions(ticket.id));
  const check = useCheckApplicability(ticket.id);
  const [checkMessage, setCheckMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const works = mayWork(me.data?.user, ticket);
  const notChecked = result.isError && errorStatus(result.error) === 404;

  const runCheck = async () => {
    setCheckMessage(null);
    try {
      await check.mutateAsync();
      setCheckMessage({ ok: true, text: t("advisories.check.done") });
    } catch (error: unknown) {
      setCheckMessage({ ok: false, text: advisoryErrorMessage(error, t) });
    }
  };

  return (
    <section className={`${styles.workPanel} ${bevelRaised}`} aria-labelledby={titleId}>
      <div className={styles.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("advisories.panel.title")}
        </Heading>
        {works && ticket.state !== "closed" ? (
          <Button disabled={check.isPending} onClick={() => void runCheck()}>
            {check.isPending ? t("advisories.check.running") : t("advisories.check.run")}
          </Button>
        ) : null}
      </div>
      <p className={styles.muted}>{t("advisories.panel.intro")}</p>
      {checkMessage !== null ? (
        <p
          role={checkMessage.ok ? "status" : "alert"}
          className={checkMessage.ok ? styles.success : styles.fieldError}
        >
          {checkMessage.text}
        </p>
      ) : null}
      {result.isPending ? <Loading /> : null}
      {notChecked ? <p className={styles.muted}>{t("advisories.panel.notChecked")}</p> : null}
      {result.isError && !notChecked ? (
        <LoadError
          message={t("advisories.panel.loadError")}
          onRetry={() => void result.refetch()}
        />
      ) : null}
      {result.data !== undefined ? <ApplicabilityFacts result={result.data} /> : null}
      <Children ticket={ticket} works={works} services={result.data?.matchedServiceIds ?? []} />
    </section>
  );
}

function ApplicabilityFacts({ result }: { result: Applicability }) {
  const t = useT();
  const criteria = result.criteria ?? [];
  const services = result.matchedServiceIds ?? [];
  const hosts = result.matchedHostIds ?? [];
  return (
    <>
      <dl className={styles.facts}>
        <dt>{t("advisories.field.status")}</dt>
        <dd>
          <Chip tone={statusTone(result.status)}>{t(`advisories.status.${result.status}`)}</Chip>
        </dd>
        <dt>{t("advisories.field.checkedAt")}</dt>
        <dd>
          <DateTime iso={result.checkedAt} />
        </dd>
        <dt>{t("advisories.field.criteria")}</dt>
        <dd>
          {criteria.length === 0 ? (
            <span className={styles.muted}>{t("advisories.none")}</span>
          ) : (
            <ul className={styles.chips} aria-label={t("advisories.field.criteria")}>
              {criteria.map((criterion) => (
                <li key={criterion}>
                  <Chip shape="box" mono>
                    {criterion}
                  </Chip>
                </li>
              ))}
            </ul>
          )}
        </dd>
        <dt>{t("advisories.field.services")}</dt>
        <dd>
          {services.length === 0 ? (
            <span className={styles.muted}>{t("advisories.none")}</span>
          ) : (
            <ul className={styles.chips} aria-label={t("advisories.field.services")}>
              {services.map((id) => (
                <li key={id}>
                  <Chip shape="box" mono>
                    {id}
                  </Chip>
                </li>
              ))}
            </ul>
          )}
        </dd>
        <dt>{t("advisories.field.hosts")}</dt>
        <dd>
          {hosts.length === 0 ? (
            <span className={styles.muted}>{t("advisories.none")}</span>
          ) : (
            <ul className={styles.list} aria-label={t("advisories.field.hosts")}>
              {hosts.map((id) => (
                <li key={id}>
                  <EntityLink entityId={id} />
                </li>
              ))}
            </ul>
          )}
        </dd>
        {result.message != null && result.message !== "" ? (
          <>
            <dt>{t("advisories.field.message")}</dt>
            <dd className={styles.text}>{result.message}</dd>
          </>
        ) : null}
      </dl>
      {result.status === "unknown" ? (
        <p className={styles.notice}>{t("advisories.unknownHint")}</p>
      ) : null}
    </>
  );
}

function Children({
  ticket,
  works,
  services,
}: {
  ticket: Ticket;
  works: boolean;
  services: readonly string[];
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [created, setCreated] = useState<readonly ChildTicket[]>([]);
  if (!works && created.length === 0) return null;
  const applicable = ticket.state === "applicable";
  return (
    <div>
      <Heading level={3}>{t("advisories.children.title")}</Heading>
      {created.length > 0 ? (
        <div role="status" className={styles.success}>
          <span>{t("advisories.children.created")}</span>
          <ul className={styles.chips}>
            {created.map((child) => (
              <li key={child.id}>
                <Chip shape="box">
                  <TicketRef ticketId={child.id} />
                </Chip>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {works && !applicable ? (
        <p className={styles.muted}>{t("advisories.children.notApplicable")}</p>
      ) : null}
      {works && applicable && !open ? (
        <Button
          variant="primary"
          onClick={() => {
            setCreated([]);
            setOpen(true);
          }}
        >
          {t("advisories.children.open")}
        </Button>
      ) : null}
      {works && applicable && open ? (
        <ChildrenForm
          ticket={ticket}
          services={services}
          onCancel={() => setOpen(false)}
          onDone={(children) => {
            setOpen(false);
            setCreated(children);
          }}
        />
      ) : null}
    </div>
  );
}

interface Draft {
  key: number;
  type: ChildType;
  title: string;
  priority: Priority;
  team: string;
  due: string;
  serviceIds: string[];
}

function truncate(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/**
 * A field the advisory's `maskedFields` names is left empty (or at its default), never
 * copied into a new work item: the marker is no title, priority or team (AN-083).
 */
function ChildrenForm({
  ticket,
  services,
  onCancel,
  onDone,
}: {
  ticket: Ticket;
  services: readonly string[];
  onCancel: () => void;
  onDone: (children: readonly ChildTicket[]) => void;
}) {
  const t = useT();
  const create = useCreateChildren(ticket.id);
  const [nextKey, setNextKey] = useState(2);
  const draftFor = (key: number, type: ChildType): Draft => ({
    key,
    type,
    title: isMasked(ticket, "title")
      ? ""
      : truncate(
          t(
            type === "threat_hunt"
              ? "advisories.children.huntTitle"
              : "advisories.children.vulnerabilityTitle",
            { title: ticket.title },
          ),
          300,
        ),
    priority: isMasked(ticket, "priority") ? "medium" : (ticket.priority ?? "medium"),
    team: isMasked(ticket, "assignmentGroupId") ? "" : (ticket.assignmentGroupId ?? ""),
    due: "",
    serviceIds: [...services],
  });
  const [drafts, setDrafts] = useState<Draft[]>(() => [
    draftFor(0, "threat_hunt"),
    draftFor(1, "vulnerability"),
  ]);
  const [failure, setFailure] = useState<string | null>(null);

  const add = (type: ChildType) => {
    setDrafts((rows) => [...rows, draftFor(nextKey, type)]);
    setNextKey((key) => key + 1);
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    if (drafts.length === 0) {
      setFailure(t("advisories.children.empty"));
      return;
    }
    const items: AdvisoryChild[] = [];
    for (const draft of drafts) {
      const title = draft.title.trim();
      if (title === "" || title.length > 300) {
        setFailure(t("advisories.invalid.title"));
        return;
      }
      const dueAt = draft.due === "" ? null : fromLocalInputValue(draft.due);
      if (dueAt === undefined) {
        setFailure(t("advisories.invalid.dueAt"));
        return;
      }
      items.push({
        type: draft.type,
        title,
        priority: draft.priority,
        assignmentGroupId: draft.team,
        serviceIds: draft.serviceIds,
        ...(dueAt === null ? {} : { dueAt }),
      });
    }
    const body = { items };
    if (!schemas.CreateAdvisoryChildrenBody.safeParse(body).success) {
      setFailure(t("advisories.error.invalid"));
      return;
    }
    try {
      onDone(await create.mutateAsync(body));
    } catch (error: unknown) {
      setFailure(advisoryErrorMessage(error, t));
    }
  };

  return (
    <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
      <Heading level={4}>{t("advisories.children.formTitle")}</Heading>
      <p className={styles.muted}>{t("advisories.children.intro")}</p>
      {drafts.map((draft, index) => (
        <ChildRow
          key={draft.key}
          index={index}
          draft={draft}
          services={services}
          onChange={(next) =>
            setDrafts((rows) => rows.map((row) => (row.key === draft.key ? next : row)))
          }
          onRemove={() => setDrafts((rows) => rows.filter((row) => row.key !== draft.key))}
        />
      ))}
      <div className={styles.actions}>
        <Button onClick={() => add("threat_hunt")}>{t("advisories.children.addHunt")}</Button>
        <Button onClick={() => add("vulnerability")}>
          {t("advisories.children.addVulnerability")}
        </Button>
      </div>
      {failure !== null ? (
        <p role="alert" className={styles.fieldError}>
          {failure}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button variant="primary" type="submit" disabled={create.isPending || drafts.length === 0}>
          {create.isPending ? t("advisories.children.submitting") : t("advisories.children.submit")}
        </Button>
        <Button onClick={onCancel}>{t("findings.shared.cancel")}</Button>
      </div>
    </form>
  );
}

function ChildRow({
  index,
  draft,
  services,
  onChange,
  onRemove,
}: {
  index: number;
  draft: Draft;
  services: readonly string[];
  onChange: (draft: Draft) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const baseId = useId();
  const groups = useQuery(assignmentGroupsQueryOptions);
  const name = t("advisories.children.row", { number: index + 1 });
  const teams = groups.data ?? [];
  const knownTeam = teams.some((group) => group.id === draft.team);
  return (
    <fieldset className={`${styles.fieldset} ${styles.row}`}>
      <legend className={styles.legend}>{name}</legend>
      <div className={styles.grid}>
        <div>
          <label className={styles.label} htmlFor={`${baseId}-type`}>
            {t("advisories.children.type")}
          </label>
          <select
            id={`${baseId}-type`}
            className={styles.select}
            value={draft.type}
            onChange={(event) => {
              const type = CHILD_TYPES.find((value) => value === event.target.value);
              if (type !== undefined) onChange({ ...draft, type });
            }}
          >
            {CHILD_TYPES.map((type) => (
              <option key={type} value={type}>
                {t(`advisories.children.type.${type}`)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className={styles.label} htmlFor={`${baseId}-title`}>
            {t("advisories.children.itemTitle")}
          </label>
          <input
            id={`${baseId}-title`}
            className={styles.input}
            value={draft.title}
            maxLength={300}
            onChange={(event) => onChange({ ...draft, title: event.target.value })}
          />
        </div>
        <div>
          <label className={styles.label} htmlFor={`${baseId}-priority`}>
            {t("advisories.children.priority")}
          </label>
          <select
            id={`${baseId}-priority`}
            className={styles.select}
            value={draft.priority}
            onChange={(event) => {
              const priority = PRIORITIES.find((value) => value === event.target.value);
              if (priority !== undefined) onChange({ ...draft, priority });
            }}
          >
            {PRIORITIES.map((priority) => (
              <option key={priority} value={priority}>
                {t(`ticket.priority.${priority}`)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className={styles.label} htmlFor={`${baseId}-team`}>
            {t("advisories.children.team")}
          </label>
          <select
            id={`${baseId}-team`}
            className={styles.select}
            value={draft.team}
            onChange={(event) => onChange({ ...draft, team: event.target.value })}
          >
            {knownTeam ? null : <option value={draft.team}>{draft.team}</option>}
            {teams.map((group) => (
              <option key={group.id} value={group.id}>
                {group.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className={styles.label} htmlFor={`${baseId}-due`}>
            {t("advisories.children.dueAt")}
          </label>
          <input
            id={`${baseId}-due`}
            type="datetime-local"
            className={styles.input}
            value={draft.due}
            onChange={(event) => onChange({ ...draft, due: event.target.value })}
          />
        </div>
      </div>
      <fieldset className={styles.fieldset}>
        <legend className={styles.legend}>{t("advisories.children.services")}</legend>
        {services.length === 0 ? (
          <p className={styles.muted}>{t("advisories.children.noServices")}</p>
        ) : (
          services.map((id) => (
            <label key={id} className={styles.choice}>
              <input
                type="checkbox"
                checked={draft.serviceIds.includes(id)}
                onChange={(event) =>
                  onChange({
                    ...draft,
                    serviceIds: event.target.checked
                      ? [...draft.serviceIds, id]
                      : draft.serviceIds.filter((service) => service !== id),
                  })
                }
              />
              <span className={mono}>{id}</span>
            </label>
          ))
        )}
      </fieldset>
      <div className={styles.actions}>
        <Button onClick={onRemove} aria-label={`${t("findings.shared.remove")} ${name}`}>
          {t("findings.shared.remove")}
        </Button>
      </div>
    </fieldset>
  );
}
