import { useQueries, useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import {
  DateTime,
  DueClock,
  fromLocalInputValue,
  Heading,
  toLocalInputValue,
  TicketRef,
  useNow,
} from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised } from "../styles/classes";
import { meQueryOptions } from "../ticket/queries";
import { isMasked } from "../ticket/masked";
import type { Ticket } from "../ticket/types";
import { Button, Chip } from "../ui";
import {
  childrenQueryOptions,
  obligationsQueryOptions,
  regimesQueryOptions,
  useCreateBreach,
  vocabulariesQueryOptions,
  type ChildTicket,
  type Obligation,
  type Regime,
} from "./api";
import { mayWork } from "../findings/sharedApi";
import { mayOpenBreach, nextDeadline, ruleName } from "./model";
import { KindLabel, PlainText, Refusal } from "./parts";

const LINE_MAX = 300;

/**
 * On an incident (AN-014, ADR 0028 PD1, PD7): the breaches it revealed, with their state and
 * next deadline, and "Possible personal-data breach" (create with the controller and the
 * moment of awareness). Each part loads on its own: a breach API outage degrades this
 * section only, never the incident page (NFR-12).
 *
 * A reader who may neither open a breach nor sees one gets nothing. The incident's team
 * sees an outage of the breach API here, and only here (NFR-12).
 */
export function IncidentBreaches({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const vocabularies = useQuery(vocabulariesQueryOptions);
  const children = useQuery(childrenQueryOptions(ticket.id));
  const [open, setOpen] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  const breaches = (children.data ?? []).filter((child) => child.type === "data_breach");
  const may = mayOpenBreach(me.data?.user, ticket, vocabularies.data);
  const vocabularyOutage =
    vocabularies.error instanceof ApiError && vocabularies.error.status === 503;
  const childrenFailed = children.isError;
  const team = mayWork(me.data?.user, ticket);
  const failed = childrenFailed || vocabularyOutage;
  const teamSeesOutage = team && failed;
  const nothingToShow = !may && breaches.length === 0 && !teamSeesOutage;
  if (nothingToShow) return null;

  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="incident-breaches"
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("breaches.incident.title")}
        </Heading>
        {may && !open ? (
          <Button
            onClick={() => {
              setOpen(true);
              setCreated(null);
            }}
          >
            {t("breaches.incident.open")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("breaches.incident.intro")}</p>
      {vocabularyOutage ? (
        <p role="status" className={shared.notice}>
          {t("breaches.error.unavailable")}
        </p>
      ) : null}
      {created !== null ? (
        <p role="status" className={shared.success}>
          {t("breaches.incident.created")} <TicketRef ticketId={created} />
        </p>
      ) : null}
      {open && vocabularies.data !== undefined ? (
        <CreateBreachForm
          incident={ticket}
          controllers={vocabularies.data.controllers}
          onDone={(id) => {
            setOpen(false);
            setCreated(id);
          }}
          onCancel={() => setOpen(false)}
        />
      ) : null}
      {childrenFailed ? (
        <p role="alert" className={shared.fieldError}>
          {t("breaches.incident.loadError")}
        </p>
      ) : breaches.length === 0 ? (
        children.isPending ? null : (
          <p className={shared.muted}>{t("breaches.incident.none")}</p>
        )
      ) : (
        <LinkedBreaches breaches={breaches} />
      )}
    </section>
  );
}

function LinkedBreaches({ breaches }: { breaches: readonly ChildTicket[] }) {
  const t = useT();
  const now = useNow();
  const regimes = useQuery(regimesQueryOptions);
  const obligations = useQueries({
    queries: breaches.map((b) => ({ ...obligationsQueryOptions(b.id), retry: false })),
  });
  return (
    <ul className={shared.list} aria-label={t("breaches.incident.linked")}>
      {breaches.map((breach, index) => {
        const read = obligations[index];
        return (
          <li key={breach.id} data-breach={breach.id}>
            <span className={shared.clockLine}>
              <TicketRef ticketId={breach.id} />
              <Chip tone="info">{t(`breaches.state.${breach.state}`)}</Chip>
              <PlainText value={breach.title} masked={isMasked(breach, "title")} />
            </span>
            <NextDeadlineLine
              obligations={read?.data}
              failed={read?.isError === true}
              regimes={regimes.data}
              now={now}
            />
          </li>
        );
      })}
    </ul>
  );
}

function NextDeadlineLine({
  obligations,
  failed,
  regimes,
  now,
}: {
  obligations: readonly Obligation[] | undefined;
  failed: boolean;
  regimes: readonly Regime[] | undefined;
  now: number;
}) {
  const t = useT();
  if (failed) return <p className={shared.muted}>{t("breaches.incident.deadlineHidden")}</p>;
  if (obligations === undefined) return null;
  const next = nextDeadline(obligations);
  if (next === undefined) return <p className={shared.muted}>{t("breaches.clock.noneOpen")}</p>;
  const regime = regimes?.find((r) => r.id === next.regimeId);
  return (
    <p className={shared.clockLine}>
      <span>
        {t("breaches.incident.next", {
          rule: ruleName(regime, next.ruleId),
          regime: regime?.name ?? next.regimeId,
        })}
      </span>
      <KindLabel deadline={next} />
      <DateTime iso={next.dueAt} />
      <DueClock dueAt={next.dueAt} now={now} warnWithinDays={0.5} />
    </p>
  );
}

function CreateBreachForm({
  incident,
  controllers,
  onDone,
  onCancel,
}: {
  incident: Ticket;
  controllers: readonly { id: string; name: string }[];
  onDone: (ticketId: string) => void;
  onCancel: () => void;
}) {
  const t = useT();
  const id = useId();
  const create = useCreateBreach(incident.id);
  const [controllerId, setControllerId] = useState(
    controllers.length === 1 ? (controllers[0]?.id ?? "") : "",
  );
  const [title, setTitle] = useState("");
  const [discoveredAt, setDiscoveredAt] = useState(() => toLocalInputValue(Date.now()));
  const [rationale, setRationale] = useState("");
  const [classification, setClassification] = useState<"confidential" | "cid">("confidential");
  const [problem, setProblem] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const at = fromLocalInputValue(discoveredAt);
    if (controllerId === "") return setProblem(t("breaches.create.controllerRequired"));
    if (title.trim() === "" || /[\r\n]/.test(title)) {
      return setProblem(t("breaches.create.titleRequired"));
    }
    if (at === undefined) return setProblem(t("breaches.create.discoveredRequired"));
    if (rationale.trim() === "" || /[\r\n]/.test(rationale)) {
      return setProblem(t("breaches.create.rationaleRequired"));
    }
    create.mutate(
      {
        controllerId,
        parentId: incident.id,
        title: title.trim(),
        discoveredAt: at,
        discoveredRationale: rationale.trim(),
        classification,
      },
      { onSuccess: (breach) => onDone(breach.id) },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.create.title")}>
      <p className={shared.muted}>{t("breaches.create.intro")}</p>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("breaches.create.controller")}</span>
          <select
            className={shared.select}
            value={controllerId}
            onChange={(e) => setControllerId(e.target.value)}
          >
            <option value="">{t("breaches.choose")}</option>
            {controllers.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("breaches.create.discoveredAt")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={discoveredAt}
            onChange={(e) => setDiscoveredAt(e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("breaches.create.classification")}</span>
          <select
            className={shared.select}
            value={classification}
            onChange={(e) => setClassification(e.target.value === "cid" ? "cid" : "confidential")}
          >
            <option value="confidential">{t("breaches.classification.confidential")}</option>
            <option value="cid">{t("breaches.classification.cid")}</option>
          </select>
        </label>
      </div>
      <div>
        <label>
          <span className={shared.label}>{t("breaches.create.titleLabel")}</span>
          <input
            className={shared.input}
            value={title}
            maxLength={LINE_MAX}
            aria-describedby={`${id}-title-hint`}
            onChange={(e) => setTitle(e.target.value)}
          />
        </label>
        <span id={`${id}-title-hint`} className={shared.hint}>
          {t("breaches.create.titleHint")}
        </span>
      </div>
      <div>
        <label>
          <span className={shared.label}>{t("breaches.create.rationale")}</span>
          <input
            className={shared.input}
            value={rationale}
            maxLength={LINE_MAX}
            aria-describedby={`${id}-why-hint`}
            onChange={(e) => setRationale(e.target.value)}
          />
        </label>
        <span id={`${id}-why-hint`} className={shared.hint}>
          {t("breaches.create.rationaleHint")}
        </span>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {create.isError ? <Refusal error={create.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={create.isPending}>
          {create.isPending ? t("breaches.saving") : t("breaches.create.submit")}
        </Button>
        <Button onClick={onCancel}>{t("breaches.cancel")}</Button>
      </div>
    </form>
  );
}
