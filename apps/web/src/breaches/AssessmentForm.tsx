import type { UseQueryResult } from "@tanstack/react-query";
import { Jurisdiction, type BreachAssessmentContent } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent, type ReactNode } from "react";

import {
  DateTime,
  fromLocalInputValue,
  Heading,
  toLocalInputValue,
  UserRef,
} from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT, type Translate } from "../i18n";
import { isMasked } from "../ticket/masked";
import { CidPlaceholder } from "../ticket/format";
import type { Ticket } from "../ticket/types";
import { Button, Chip } from "../ui";
import {
  useSaveAssessment,
  type Assessment,
  type AssessmentContent,
  type Vocabularies,
} from "./api";
import styles from "./Breaches.module.css";
import {
  countInput,
  describeInput,
  isBelowSuggestion,
  parseCount,
  type Count,
  type CountInput,
} from "./model";
import { PlainText, Refusal } from "./parts";

export const BREACH_TYPES = ["confidentiality", "integrity", "availability"] as const;
export const LEVELS = ["low", "medium", "high"] as const;
export const RATINGS = ["unlikely", "risk", "high"] as const;
export const PROTECTION = [
  "encrypted_key_safe",
  "encrypted_key_exposed",
  "pseudonymised",
  "none",
] as const;
export const INFORMATION = ["yes", "no", "dispensed"] as const;
export const GROUNDS = [
  "third_party_interest",
  "confidentiality_duty",
  "impossible_or_disproportionate",
  "public_announcement",
  "encrypted",
  "risk_no_longer_likely",
] as const;
const JURISDICTIONS: readonly string[] = Object.values(Jurisdiction);
const EDITABLE = new Set(["new", "assessing", "signed_off"]);

type Content = AssessmentContent;
type Body = BreachAssessmentContent;

interface FormState {
  breachTypes: string[];
  occurredFrom: string;
  occurredTo: string;
  dataCategories: string[];
  subjectCategories: string[];
  subjects: CountInput;
  records: CountInput;
  jurisdictions: string[];
  processor: boolean;
  processorName: string;
  processorAt: string;
  dataProtected: string;
  consequencesMd: string;
  likelyHarms: string[];
  measuresMd: string;
  likelihood: string;
  severity: string;
  riskRating: string;
  information: string;
  ground: string;
  rationaleMd: string;
}

function initial(content: Content | undefined): FormState {
  return {
    breachTypes: [...(content?.breachTypes ?? [])],
    occurredFrom: content?.occurredFrom == null ? "" : toLocalInputValue(content.occurredFrom),
    occurredTo: content?.occurredTo == null ? "" : toLocalInputValue(content.occurredTo),
    dataCategories: [...(content?.dataCategories ?? [])],
    subjectCategories: [...(content?.subjectCategories ?? [])],
    subjects: countInput(content?.subjectsApprox),
    records: countInput(content?.recordsApprox),
    jurisdictions: [...(content?.subjectJurisdictions ?? [])],
    processor: content?.processor != null,
    processorName: content?.processor?.name ?? "",
    processorAt:
      content?.processor?.notifiedAt == null ? "" : toLocalInputValue(content.processor.notifiedAt),
    dataProtected: content?.dataProtected ?? "",
    consequencesMd: content?.consequencesMd ?? "",
    likelyHarms: [...(content?.likelyHarms ?? [])],
    measuresMd: content?.measuresMd ?? "",
    likelihood: content?.likelihood ?? "",
    severity: content?.severity ?? "",
    riskRating: content?.riskRating ?? "",
    information: content?.subjectInformationNeeded ?? "",
    ground: content?.subjectInformationGround ?? "",
    rationaleMd: content?.rationaleMd ?? "",
  };
}

type Problem = { field: string; key: string };

/** The request content, or the first problem the person can fix before sending. */
export function toContent(state: FormState): BreachAssessmentContent | Problem {
  const subjects = parseCount(state.subjects);
  if (subjects === "invalid") return { field: "subjects", key: "breaches.form.countInvalid" };
  const records = parseCount(state.records);
  if (records === "invalid") return { field: "records", key: "breaches.form.countInvalid" };
  const from = state.occurredFrom === "" ? null : fromLocalInputValue(state.occurredFrom);
  const to = state.occurredTo === "" ? null : fromLocalInputValue(state.occurredTo);
  if (from === undefined || to === undefined) {
    return { field: "occurred", key: "breaches.form.timeInvalid" };
  }
  if (from !== null && to !== null && Date.parse(from) > Date.parse(to)) {
    return { field: "occurred", key: "breaches.form.timeOrder" };
  }
  let processor: Body["processor"] = null;
  if (state.processor) {
    const at = fromLocalInputValue(state.processorAt);
    if (state.processorName.trim() === "" || at === undefined) {
      return { field: "processor", key: "breaches.form.processorInvalid" };
    }
    processor = { name: state.processorName.trim(), notifiedAt: at };
  }
  if (state.information === "dispensed" && state.ground === "") {
    return { field: "ground", key: "breaches.form.groundRequired" };
  }
  if (state.rationaleMd.trim() === "") {
    return { field: "rationale", key: "breaches.form.rationaleRequired" };
  }
  const opt = <T extends string>(value: string): T | null => (value === "" ? null : (value as T));
  return {
    breachTypes: state.breachTypes as NonNullable<Body["breachTypes"]>,
    occurredFrom: from,
    occurredTo: to,
    dataCategories: state.dataCategories,
    subjectCategories: state.subjectCategories as NonNullable<Body["subjectCategories"]>,
    subjectsApprox: subjects,
    recordsApprox: records,
    subjectJurisdictions: state.jurisdictions as NonNullable<Body["subjectJurisdictions"]>,
    processor,
    dataProtected: opt<NonNullable<Body["dataProtected"]>>(state.dataProtected),
    consequencesMd: state.consequencesMd,
    likelyHarms: state.likelyHarms,
    measuresMd: state.measuresMd,
    likelihood: opt<NonNullable<Body["likelihood"]>>(state.likelihood),
    severity: opt<NonNullable<Body["severity"]>>(state.severity),
    riskRating: opt<NonNullable<Body["riskRating"]>>(state.riskRating),
    subjectInformationNeeded: opt<NonNullable<Body["subjectInformationNeeded"]>>(state.information),
    subjectInformationGround:
      state.information === "dispensed"
        ? opt<NonNullable<Body["subjectInformationGround"]>>(state.ground)
        : null,
    rationaleMd: state.rationaleMd,
  };
}

function isProblem(value: Body | Problem): value is Problem {
  return "key" in value && "field" in value && !("rationaleMd" in value);
}

/**
 * The breach assessment (AN-014, ADR 0028 PD2): the form with the vocabularies of the
 * `privacy` version in force, counts as a number or a range with "estimate", the suggested
 * rating with the inputs that produced it, and the rationale. Each save is a new revision
 * against the revision the person saw (`409 stale_revision` reloads, never overwrites).
 * On a `cid` breach without need-to-know the free text reads masked, as the API returns it;
 * the page never tries to unmask it, and a masked field is sent back as it is (the API
 * keeps the stored text).
 *
 * The save mutation lives here, not in the form: the form is keyed by the revision, so a
 * save (or a stale revision, which reloads) starts it again from what the API now holds.
 */
export function AssessmentSection({
  ticket,
  assessment,
  vocabularies,
  works,
}: {
  ticket: Ticket;
  assessment: UseQueryResult<Assessment | null>;
  vocabularies: Vocabularies | undefined;
  works: boolean;
}) {
  const t = useT();
  const titleId = useId();
  const editable = works && EDITABLE.has(ticket.state);
  const current = assessment.data ?? null;
  const save = useSaveAssessment(ticket.id);
  return (
    <section className={styles.section} aria-labelledby={titleId}>
      <Heading level={3} id={titleId}>
        {t("breaches.assessment.title")}
      </Heading>
      {assessment.isPending ? (
        <p role="status" className={shared.muted}>
          {t("common.loading")}
        </p>
      ) : assessment.isError ? (
        <Refusal error={assessment.error} />
      ) : (
        <>
          {current === null ? (
            <p>{t("breaches.assessment.none")}</p>
          ) : (
            <p className={shared.muted}>
              {t("breaches.revision", { revision: current.revision })} ·{" "}
              <UserRef userId={current.assessedBy} /> ·{" "}
              {isMasked(current, "assessedAt") ? (
                <CidPlaceholder />
              ) : (
                <DateTime iso={current.assessedAt} />
              )}
            </p>
          )}
          {current !== null ? (
            <Suggestion assessment={current} vocabularies={vocabularies} />
          ) : null}
          {editable && vocabularies !== undefined ? (
            <AssessmentForm
              key={current?.revision ?? 0}
              save={save}
              assessment={current}
              vocabularies={vocabularies}
            />
          ) : current !== null ? (
            <AssessmentView assessment={current} vocabularies={vocabularies} />
          ) : null}
          {save.isError ? <Refusal error={save.error} /> : null}
          {save.isSuccess ? (
            <p role="status" className={shared.success}>
              {t("breaches.assessment.saved", { revision: save.data.revision })}
            </p>
          ) : null}
          {editable && vocabularies === undefined ? (
            <p className={shared.muted}>{t("breaches.assessment.noVocabularies")}</p>
          ) : null}
        </>
      )}
    </section>
  );
}

function Suggestion({
  assessment,
  vocabularies,
}: {
  assessment: Assessment;
  vocabularies: Vocabularies | undefined;
}) {
  const t = useT();
  const suggested = assessment.suggestedRating ?? null;
  const rating = assessment.content.riskRating ?? null;
  const hints = assessment.suggestedDataCategories ?? [];
  const places = assessment.suggestedJurisdictions ?? [];
  if (suggested === null && hints.length === 0 && places.length === 0) return null;
  return (
    <div className={styles.suggestion} data-testid="suggestion">
      {suggested !== null ? (
        <>
          <p>
            {t("breaches.suggestion.rating")}{" "}
            <Chip tone="warning">{t(`breaches.rating.${suggested}`)}</Chip>
          </p>
          <ul aria-label={t("breaches.suggestion.inputs")}>
            {(assessment.suggestionInputs ?? []).map((id) => (
              <li key={id}>{inputText(id, vocabularies, t)}</li>
            ))}
          </ul>
          {isBelowSuggestion(rating, suggested) ? <p>{t("breaches.suggestion.below")}</p> : null}
        </>
      ) : null}
      {hints.length > 0 ? (
        <p>
          {t("breaches.suggestion.categories", {
            categories: hints.map((c) => categoryLabel(c, vocabularies)).join(", "),
          })}
        </p>
      ) : null}
      {places.length > 0 ? (
        <p>{t("breaches.suggestion.jurisdictions", { jurisdictions: places.join(", ") })}</p>
      ) : null}
      <p className={shared.hint}>{t("breaches.suggestion.hint")}</p>
    </div>
  );
}

function inputText(id: string, vocabularies: Vocabularies | undefined, t: Translate): string {
  const input = describeInput(id, vocabularies);
  if (input.kind === "matrix") {
    return t("breaches.suggestion.matrix", {
      likelihood: t(`breaches.level.${input.likelihood}`),
      severity: t(`breaches.level.${input.severity}`),
    });
  }
  if (input.kind === "floor") {
    return t("breaches.suggestion.floor", { why: input.why ?? input.id });
  }
  return input.id;
}

function categoryLabel(id: string, vocabularies: Vocabularies | undefined): string {
  return vocabularies?.dataCategories.find((c) => c.id === id)?.label ?? id;
}

function harmLabel(id: string, vocabularies: Vocabularies | undefined): string {
  return vocabularies?.likelyHarms?.find((h) => h.id === id)?.label ?? id;
}

function subjectLabel(id: string, vocabularies: Vocabularies | undefined): string {
  return vocabularies?.subjectCategories.find((s) => s.id === id)?.label ?? id;
}

function countText(count: Count | null | undefined, t: Translate): string {
  if (count == null) return t("breaches.notAssessed");
  const value =
    count.min === count.max
      ? t("breaches.count.number", { count: count.min })
      : t("breaches.count.range", { min: count.min, max: count.max });
  return count.estimate === false ? value : t("breaches.count.estimate", { value });
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

/** The assessment as it is, for readers who do not work the breach (the auditor) and after `notifying`. */
export function AssessmentView({
  assessment,
  vocabularies,
}: {
  assessment: Assessment;
  vocabularies: Vocabularies | undefined;
}) {
  const t = useT();
  const content = assessment.content;
  const list = (values: readonly string[], label: (v: string) => string) =>
    values.length === 0 ? t("breaches.notAssessed") : values.map(label).join(", ");
  return (
    <dl className={shared.facts} data-testid="assessment-view">
      <Fact label={t("breaches.field.breachTypes")}>
        {list(content.breachTypes ?? [], (v) => t(`breaches.breachType.${v}`))}
      </Fact>
      <Fact label={t("breaches.field.occurred")}>
        {content.occurredFrom == null && content.occurredTo == null ? (
          t("breaches.notKnown")
        ) : (
          <>
            <DateTime iso={content.occurredFrom} /> – <DateTime iso={content.occurredTo} />
          </>
        )}
      </Fact>
      <Fact label={t("breaches.field.dataCategories")}>
        {list(content.dataCategories ?? [], (v) => categoryLabel(v, vocabularies))}
      </Fact>
      <Fact label={t("breaches.field.subjectCategories")}>
        {list(content.subjectCategories ?? [], (v) => subjectLabel(v, vocabularies))}
      </Fact>
      <Fact label={t("breaches.field.subjectsApprox")}>{countText(content.subjectsApprox, t)}</Fact>
      <Fact label={t("breaches.field.recordsApprox")}>{countText(content.recordsApprox, t)}</Fact>
      <Fact label={t("breaches.field.jurisdictions")}>
        {list(content.subjectJurisdictions ?? [], (v) =>
          v === "other" ? t("breaches.otherPlace") : v,
        )}
      </Fact>
      <Fact label={t("breaches.field.processor")}>
        {content.processor == null ? (
          t("breaches.none")
        ) : (
          <>
            {content.processor.name} <DateTime iso={content.processor.notifiedAt} />
          </>
        )}
      </Fact>
      <Fact label={t("breaches.field.dataProtected")}>
        {content.dataProtected == null
          ? t("breaches.notAssessed")
          : t(`breaches.protection.${content.dataProtected}`)}
      </Fact>
      <Fact label={t("breaches.field.consequences")}>
        <PlainText
          value={content.consequencesMd ?? ""}
          masked={isMasked(assessment, "content.consequencesMd")}
          block
        />
      </Fact>
      <Fact label={t("breaches.field.likelyHarms")}>
        {list(content.likelyHarms ?? [], (v) => harmLabel(v, vocabularies))}
      </Fact>
      <Fact label={t("breaches.field.measures")}>
        <PlainText
          value={content.measuresMd ?? ""}
          masked={isMasked(assessment, "content.measuresMd")}
          block
        />
      </Fact>
      <Fact label={t("breaches.field.likelihood")}>
        {content.likelihood == null
          ? t("breaches.notAssessed")
          : t(`breaches.level.${content.likelihood}`)}
      </Fact>
      <Fact label={t("breaches.field.severity")}>
        {content.severity == null
          ? t("breaches.notAssessed")
          : t(`breaches.level.${content.severity}`)}
      </Fact>
      <Fact label={t("breaches.field.riskRating")}>
        {content.riskRating == null
          ? t("breaches.notAssessed")
          : t(`breaches.rating.${content.riskRating}`)}
      </Fact>
      <Fact label={t("breaches.field.subjectInformationNeeded")}>
        {content.subjectInformationNeeded == null
          ? t("breaches.notAssessed")
          : t(`breaches.information.${content.subjectInformationNeeded}`)}
        {content.subjectInformationGround == null
          ? null
          : ` (${t(`breaches.ground.${content.subjectInformationGround}`)})`}
      </Fact>
      <Fact label={t("breaches.field.rationale")}>
        <PlainText
          value={content.rationaleMd}
          masked={isMasked(assessment, "content.rationaleMd")}
          block
        />
      </Fact>
    </dl>
  );
}

function toggle(values: readonly string[], value: string, on: boolean): string[] {
  return on ? [...values.filter((v) => v !== value), value] : values.filter((v) => v !== value);
}

function Checks({
  legend,
  options,
  values,
  onChange,
  marks,
}: {
  legend: string;
  options: readonly { id: string; label: string }[];
  values: readonly string[];
  onChange: (values: string[]) => void;
  marks?: (id: string) => ReactNode;
}) {
  return (
    <fieldset className={shared.fieldset}>
      <legend className={shared.legend}>{legend}</legend>
      <ul className={styles.checks}>
        {options.map((option) => (
          <li key={option.id}>
            <label className={shared.choice}>
              <input
                type="checkbox"
                checked={values.includes(option.id)}
                onChange={(e) => onChange(toggle(values, option.id, e.target.checked))}
              />
              <span>
                {option.label}
                {marks?.(option.id)}
              </span>
            </label>
          </li>
        ))}
      </ul>
    </fieldset>
  );
}

function CountField({
  legend,
  value,
  onChange,
}: {
  legend: string;
  value: CountInput;
  onChange: (value: CountInput) => void;
}) {
  const t = useT();
  return (
    <fieldset className={shared.fieldset}>
      <legend className={shared.legend}>{legend}</legend>
      <div className={shared.actions}>
        <label className={shared.choice}>
          <input
            type="radio"
            checked={value.mode === "number"}
            onChange={() => onChange({ ...value, mode: "number" })}
          />
          {t("breaches.count.modeNumber")}
        </label>
        <label className={shared.choice}>
          <input
            type="radio"
            checked={value.mode === "range"}
            onChange={() => onChange({ ...value, mode: "range" })}
          />
          {t("breaches.count.modeRange")}
        </label>
        <label className={shared.choice}>
          <input
            type="checkbox"
            checked={value.estimate}
            onChange={(e) => onChange({ ...value, estimate: e.target.checked })}
          />
          {t("breaches.count.estimateLabel")}
        </label>
      </div>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>
            {value.mode === "number" ? t("breaches.count.value") : t("breaches.count.min")}
          </span>
          <input
            className={shared.input}
            inputMode="numeric"
            value={value.min}
            onChange={(e) => onChange({ ...value, min: e.target.value })}
          />
        </label>
        {value.mode === "range" ? (
          <label>
            <span className={shared.label}>{t("breaches.count.max")}</span>
            <input
              className={shared.input}
              inputMode="numeric"
              value={value.max}
              onChange={(e) => onChange({ ...value, max: e.target.value })}
            />
          </label>
        ) : null}
      </div>
    </fieldset>
  );
}

function Choice({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: readonly { id: string; label: string }[];
  onChange: (value: string) => void;
}) {
  const t = useT();
  return (
    <label>
      <span className={shared.label}>{label}</span>
      <select className={shared.select} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{t("breaches.notAssessed")}</option>
        {options.map((o) => (
          <option key={o.id} value={o.id}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

/** A free-text field; a masked one is shown masked and sent back unchanged. */
function TextField({
  label,
  value,
  masked,
  onChange,
  hint,
}: {
  label: string;
  value: string;
  /** The API masked this field for the reader (`maskedFields`, AN-079). */
  masked: boolean;
  onChange: (value: string) => void;
  hint?: string;
}) {
  const t = useT();
  if (masked) {
    return (
      <div>
        <span className={shared.label}>{label}</span>
        <CidPlaceholder block />
        <p className={shared.hint}>{t("breaches.form.maskedKept")}</p>
      </div>
    );
  }
  return (
    <div>
      <label>
        <span className={shared.label}>{label}</span>
        <textarea
          className={shared.textarea}
          rows={3}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
      </label>
      {hint === undefined ? null : <span className={shared.hint}>{hint}</span>}
    </div>
  );
}

function AssessmentForm({
  save,
  assessment,
  vocabularies,
}: {
  save: ReturnType<typeof useSaveAssessment>;
  assessment: Assessment | null;
  vocabularies: Vocabularies;
}) {
  const t = useT();
  const [state, setState] = useState<FormState>(() => initial(assessment?.content));
  const [problem, setProblem] = useState<string | null>(null);
  const set = <K extends keyof FormState>(key: K, value: FormState[K]) =>
    setState((s) => ({ ...s, [key]: value }));
  const hinted = new Set(assessment?.suggestedDataCategories ?? []);
  const hintedPlaces = new Set<string>(assessment?.suggestedJurisdictions ?? []);
  const levels = LEVELS.map((id) => ({ id, label: t(`breaches.level.${id}`) }));

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    const content = toContent(state);
    if (isProblem(content)) {
      setProblem(t(content.key));
      return;
    }
    save.mutate({ baseRevision: assessment?.revision ?? 0, content });
  };

  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("breaches.assessment.form")}>
      <Checks
        legend={t("breaches.field.breachTypes")}
        options={BREACH_TYPES.map((id) => ({ id, label: t(`breaches.breachType.${id}`) }))}
        values={state.breachTypes}
        onChange={(v) => set("breachTypes", v)}
      />
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("breaches.field.occurredFrom")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={state.occurredFrom}
            onChange={(e) => set("occurredFrom", e.target.value)}
          />
        </label>
        <label>
          <span className={shared.label}>{t("breaches.field.occurredTo")}</span>
          <input
            className={shared.input}
            type="datetime-local"
            value={state.occurredTo}
            onChange={(e) => set("occurredTo", e.target.value)}
          />
        </label>
      </div>
      <Checks
        legend={t("breaches.field.dataCategories")}
        options={vocabularies.dataCategories}
        values={state.dataCategories}
        onChange={(v) => set("dataCategories", v)}
        marks={(id) => {
          const entry = vocabularies.dataCategories.find((c) => c.id === id);
          return (
            <>
              {entry?.sensitive === true ? <> · {t("breaches.mark.sensitive")}</> : null}
              {entry?.clientIdentifying === true ? <> · {t("breaches.mark.cid")}</> : null}
              {hinted.has(id) ? <> · {t("breaches.mark.suggested")}</> : null}
            </>
          );
        }}
      />
      <Checks
        legend={t("breaches.field.subjectCategories")}
        options={vocabularies.subjectCategories}
        values={state.subjectCategories}
        onChange={(v) => set("subjectCategories", v)}
      />
      <div className={shared.grid}>
        <CountField
          legend={t("breaches.field.subjectsApprox")}
          value={state.subjects}
          onChange={(v) => set("subjects", v)}
        />
        <CountField
          legend={t("breaches.field.recordsApprox")}
          value={state.records}
          onChange={(v) => set("records", v)}
        />
      </div>
      <Checks
        legend={t("breaches.field.jurisdictions")}
        options={JURISDICTIONS.map((id) => ({
          id,
          label: id === "other" ? t("breaches.otherPlace") : id,
        }))}
        values={state.jurisdictions}
        onChange={(v) => set("jurisdictions", v)}
        marks={(id) => (hintedPlaces.has(id) ? <> · {t("breaches.mark.suggested")}</> : null)}
      />
      <fieldset className={shared.fieldset}>
        <legend className={shared.legend}>{t("breaches.field.processor")}</legend>
        <label className={shared.choice}>
          <input
            type="checkbox"
            checked={state.processor}
            onChange={(e) => set("processor", e.target.checked)}
          />
          {t("breaches.form.processorInvolved")}
        </label>
        {state.processor ? (
          <div className={shared.grid}>
            <label>
              <span className={shared.label}>{t("breaches.form.processorName")}</span>
              <input
                className={shared.input}
                maxLength={200}
                value={state.processorName}
                onChange={(e) => set("processorName", e.target.value)}
              />
            </label>
            <label>
              <span className={shared.label}>{t("breaches.form.processorAt")}</span>
              <input
                className={shared.input}
                type="datetime-local"
                value={state.processorAt}
                onChange={(e) => set("processorAt", e.target.value)}
              />
            </label>
          </div>
        ) : null}
      </fieldset>
      <Choice
        label={t("breaches.field.dataProtected")}
        value={state.dataProtected}
        options={PROTECTION.map((id) => ({ id, label: t(`breaches.protection.${id}`) }))}
        onChange={(v) => set("dataProtected", v)}
      />
      <TextField
        label={t("breaches.field.consequences")}
        value={state.consequencesMd}
        masked={isMasked(assessment, "content.consequencesMd")}
        onChange={(v) => set("consequencesMd", v)}
        hint={t("breaches.form.plainLanguage")}
      />
      <Checks
        legend={t("breaches.field.likelyHarms")}
        options={vocabularies.likelyHarms ?? []}
        values={state.likelyHarms}
        onChange={(v) => set("likelyHarms", v)}
      />
      <TextField
        label={t("breaches.field.measures")}
        value={state.measuresMd}
        masked={isMasked(assessment, "content.measuresMd")}
        onChange={(v) => set("measuresMd", v)}
      />
      <div className={shared.grid}>
        <Choice
          label={t("breaches.field.likelihood")}
          value={state.likelihood}
          options={levels}
          onChange={(v) => set("likelihood", v)}
        />
        <Choice
          label={t("breaches.field.severity")}
          value={state.severity}
          options={levels}
          onChange={(v) => set("severity", v)}
        />
        <Choice
          label={t("breaches.field.riskRating")}
          value={state.riskRating}
          options={RATINGS.map((id) => ({ id, label: t(`breaches.rating.${id}`) }))}
          onChange={(v) => set("riskRating", v)}
        />
      </div>
      {assessment?.suggestedRating != null && state.riskRating !== assessment.suggestedRating ? (
        <div className={shared.actions}>
          <Button size="small" onClick={() => set("riskRating", assessment.suggestedRating ?? "")}>
            {t("breaches.suggestion.use", {
              rating: t(`breaches.rating.${assessment.suggestedRating}`),
            })}
          </Button>
        </div>
      ) : null}
      <p className={shared.hint}>{t("breaches.form.suggestionAfterSave")}</p>
      <div className={shared.grid}>
        <Choice
          label={t("breaches.field.subjectInformationNeeded")}
          value={state.information}
          options={INFORMATION.map((id) => ({ id, label: t(`breaches.information.${id}`) }))}
          onChange={(v) => set("information", v)}
        />
        {state.information === "dispensed" ? (
          <Choice
            label={t("breaches.field.ground")}
            value={state.ground}
            options={GROUNDS.map((id) => ({ id, label: t(`breaches.ground.${id}`) }))}
            onChange={(v) => set("ground", v)}
          />
        ) : null}
      </div>
      <TextField
        label={t("breaches.field.rationale")}
        value={state.rationaleMd}
        masked={isMasked(assessment, "content.rationaleMd")}
        onChange={(v) => set("rationaleMd", v)}
        hint={t("breaches.form.rationaleHint")}
      />
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      <Button type="submit" variant="primary" disabled={save.isPending}>
        {save.isPending ? t("breaches.saving") : t("breaches.assessment.save")}
      </Button>
    </form>
  );
}
