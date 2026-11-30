import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { assignmentGroupsQueryOptions, meQueryOptions } from "../ticket/queries";
import type { Ticket } from "../ticket/types";
import { Button } from "../ui";
import { triggerSignalsQueryOptions, useOpenCase } from "./api";
import {
  INCIDENT_TRIGGERS,
  caseClassifications,
  isJustification,
  type CaseClassification,
  subjectChoices,
  suggestedTrigger,
  type IncidentTrigger,
  type SessionUserLike,
} from "./model";
import { CaseRef, Refusal } from "./parts";

const INVESTIGATORS = new Set(["analyst_l2", "incident_responder", "soc_lead"]);

/** The caller's teams that own insider risk (capability `ueba`), if they investigate. */
export function owningTeams(
  user: SessionUserLike | undefined,
  groups: readonly { id: string; capability: string }[] | undefined,
): string[] {
  if (user === undefined || !user.roles.some((r) => INVESTIGATORS.has(r))) return [];
  const mine = new Set(user.groupIds ?? []);
  return (groups ?? []).filter((g) => g.capability === "ueba" && mine.has(g.id)).map((g) => g.id);
}

/**
 * "Open insider case" on an incident (ADR 0029 IR2, AN-025), for the team that owns insider
 * risk: a member with an investigating role of a team of capability `ueba` (the demo's
 * Insider Risk; the API checks the topic `insider` and every floor). The trigger kind and
 * the reference (this incident) are prefilled; the subject is one of the users the
 * incident's signals name (IRG4). Each refusal is shown by its code with its floor: a UEBA
 * incident (IRG1), a subject not in the trigger (IRG4), a legal entity not covered (IRG8).
 * The new case is linked to the incident, never its child, and this panel never lists the
 * incident's cases (IR4: no path from a person or an incident to a case). The
 * classification is never offered below the incident's (AN-047, IR1: a `cid` incident's
 * case is `cid`); the API decides (`classification_below_trigger`).
 */
export function OpenInsiderCase({ ticket }: { ticket: Ticket }) {
  const t = useT();
  const titleId = useId();
  const me = useQuery(meQueryOptions);
  const groups = useQuery(assignmentGroupsQueryOptions);
  const teams = owningTeams(me.data?.user, groups.data);
  const [open, setOpen] = useState(false);
  const [created, setCreated] = useState<string | null>(null);
  if (ticket.type !== "incident" || teams.length === 0) return null;
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="open-insider-case"
    >
      <div className={shared.panelHeader}>
        <Heading level={2} id={titleId}>
          {t("insider.open.title")}
        </Heading>
        {!open ? (
          <Button
            onClick={() => {
              setOpen(true);
              setCreated(null);
            }}
          >
            {t("insider.open.button")}
          </Button>
        ) : null}
      </div>
      <p className={shared.muted}>{t("insider.open.intro")}</p>
      {created !== null ? (
        <p role="status" className={shared.success}>
          {t("insider.open.created")} <CaseRef ticketId={created} />
        </p>
      ) : null}
      {open ? (
        <OpenForm
          incident={ticket}
          teams={teams}
          onDone={(id) => {
            setOpen(false);
            setCreated(id);
          }}
          onCancel={() => setOpen(false)}
        />
      ) : null}
    </section>
  );
}

function OpenForm({
  incident,
  teams,
  onDone,
  onCancel,
}: {
  incident: Ticket;
  teams: readonly string[];
  onDone: (ticketId: string) => void;
  onCancel: () => void;
}) {
  const t = useT();
  const id = useId();
  const signals = useQuery(triggerSignalsQueryOptions(incident.id));
  const items = signals.data?.items ?? [];
  const subjects = subjectChoices(items);
  const create = useOpenCase();
  const [kind, setKind] = useState<IncidentTrigger | undefined>(undefined);
  const [subject, setSubject] = useState("");
  const [team, setTeam] = useState(teams.length === 1 ? (teams[0] ?? "") : "");
  const allowed = caseClassifications(incident.classification);
  const [classification, setClassification] = useState<CaseClassification | "">(allowed.initial);
  const [summary, setSummary] = useState("");
  const [description, setDescription] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const trigger = kind ?? suggestedTrigger(items);
  const chosenSubject = subject !== "" ? subject : subjects.length === 1 ? (subjects[0] ?? "") : "";

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (chosenSubject === "") return setProblem(t("insider.open.subjectRequired"));
    if (team === "") return setProblem(t("insider.open.teamRequired"));
    if (!isJustification(summary)) return setProblem(t("insider.workflow.justificationRequired"));
    if (classification === "") return setProblem(t("insider.open.classificationRequired"));
    create.mutate(
      {
        trigger: { kind: trigger, reference: incident.id, summary: summary.trim() },
        subjectEntityId: chosenSubject,
        assignmentGroupId: team,
        classification,
        descriptionMd: description,
      },
      { onSuccess: (opened) => onDone(opened.ticketId) },
    );
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.open.button")}>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.open.kind")}</span>
          <select
            className={shared.select}
            value={trigger}
            onChange={(e) =>
              setKind(INCIDENT_TRIGGERS.find((k) => k === e.target.value) ?? "security_incident")
            }
          >
            {INCIDENT_TRIGGERS.map((k) => (
              <option key={k} value={k}>
                {t(`insider.trigger.${k}`)}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("insider.open.reference")}</span>
          <input className={shared.input} value={incident.id} readOnly />
        </label>
        <label>
          <span className={shared.label}>{t("insider.open.team")}</span>
          <select className={shared.select} value={team} onChange={(e) => setTeam(e.target.value)}>
            <option value="">{t("insider.open.choose")}</option>
            {teams.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("insider.open.classification")}</span>
          <select
            className={shared.select}
            value={classification}
            aria-describedby={`${id}-classification`}
            onChange={(e) =>
              setClassification(allowed.options.find((c) => c === e.target.value) ?? "")
            }
          >
            {allowed.initial === "" ? <option value="">{t("insider.open.choose")}</option> : null}
            {allowed.options.map((c) => (
              <option key={c} value={c}>
                {t(`insider.classification.${c}`)}
              </option>
            ))}
          </select>
        </label>
        <span id={`${id}-classification`} className={shared.hint}>
          {t("insider.open.classificationHint")}
        </span>
      </div>
      {signals.isError ? (
        <p role="alert" className={shared.fieldError}>
          {t("insider.open.signalsError")}
        </p>
      ) : signals.isSuccess && subjects.length === 0 ? (
        <p role="status" className={shared.notice}>
          {t("insider.open.noSubjects")}
        </p>
      ) : (
        <label>
          <span className={shared.label}>{t("insider.open.subject")}</span>
          <select
            className={shared.select}
            value={chosenSubject}
            onChange={(e) => setSubject(e.target.value)}
          >
            <option value="">{t("insider.open.choose")}</option>
            {subjects.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
      )}
      <div>
        <label>
          <span className={shared.label}>{t("insider.open.summary")}</span>
          <input
            className={shared.input}
            value={summary}
            maxLength={2000}
            aria-describedby={`${id}-summary`}
            onChange={(e) => setSummary(e.target.value)}
          />
        </label>
        <span id={`${id}-summary`} className={shared.hint}>
          {t("insider.open.summaryHint")}
        </span>
      </div>
      <label>
        <span className={shared.label}>
          {t("insider.open.description")} ({t("insider.optional")})
        </span>
        <textarea
          className={shared.textarea}
          value={description}
          rows={3}
          onChange={(e) => setDescription(e.target.value)}
        />
      </label>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {create.isError ? <Refusal error={create.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={create.isPending}>
          {create.isPending ? t("insider.saving") : t("insider.open.submit")}
        </Button>
        <Button onClick={onCancel}>{t("insider.cancel")}</Button>
      </div>
    </form>
  );
}
