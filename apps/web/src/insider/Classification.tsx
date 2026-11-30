import { useId, useState, type FormEvent } from "react";

import { DateTime, Heading } from "../findings/shared";
import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { Button } from "../ui";
import { useRaiseClassification, type ClassificationRaise, type InsiderCase } from "./api";
import { isJustification, raiseTargets, worksCase, type SessionUserLike } from "./model";
import { PlainText, Refusal, useOutage } from "./parts";
import { TriggerRef } from "./TriggerRef";

/**
 * The case's classification after the opening (AN-054, ADR 0029 IR1): where it came from
 * (the trigger incident rose, or a person who works the case raised it, and when), and for
 * the owning team a form that raises it with a note. Only upward: the form offers no level
 * at or below the case's own, and the API refuses one anyway (`classification_not_raised`).
 * A note masked for a reader without clearance shows the CID placeholder.
 */
export function Classification({
  insiderCase: c,
  user,
}: {
  insiderCase: InsiderCase;
  user: SessionUserLike | undefined;
}) {
  const t = useT();
  const titleId = useId();
  const raises = c.classificationRaises ?? [];
  const team = worksCase(user, c);
  const targets = raiseTargets(c.classification);
  return (
    <section
      className={`${shared.workPanel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="insider-classification"
    >
      <Heading level={2} id={titleId}>
        {t("insider.raise.title")}
      </Heading>
      {raises.length === 0 ? (
        <p className={shared.muted}>{t("insider.raise.atOpening")}</p>
      ) : (
        <ul className={shared.list}>
          {raises.map((r) => (
            <Raise key={r.id} raise={r} />
          ))}
        </ul>
      )}
      {team && targets.length > 0 ? <RaiseForm insiderCase={c} targets={targets} /> : null}
    </section>
  );
}

function Raise({ raise: r }: { raise: ClassificationRaise }) {
  const t = useT();
  const levels = {
    from: t(`insider.classification.${r.fromClassification}`),
    to: t(`insider.classification.${r.toClassification}`),
  };
  return (
    <li data-testid="insider-raise">
      <p>
        {r.source === "trigger" ? (
          <>
            {t("insider.raise.byTrigger", levels)}{" "}
            {r.triggerTicketId != null ? <TriggerRef reference={r.triggerTicketId} /> : null}
          </>
        ) : (
          t("insider.raise.byPerson", { ...levels, userId: r.raisedBy ?? "" })
        )}
      </p>
      <p className={shared.muted}>
        <DateTime iso={r.raisedAt} />
      </p>
      {r.note != null && r.note !== "" ? (
        <PlainText value={r.note} masked={r.masked} block />
      ) : null}
    </li>
  );
}

function RaiseForm({
  insiderCase: c,
  targets,
}: {
  insiderCase: InsiderCase;
  targets: readonly ("confidential" | "cid")[];
}) {
  const t = useT();
  const id = useId();
  const raise = useRaiseClassification(c.ticketId);
  const { report } = useOutage();
  const [level, setLevel] = useState<"confidential" | "cid" | "">(
    targets.length === 1 ? (targets[0] ?? "") : "",
  );
  const [note, setNote] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (level === "") return setProblem(t("insider.raise.levelRequired"));
    if (!isJustification(note)) return setProblem(t("insider.raise.noteRequired"));
    raise.mutate({ classification: level, note: note.trim() }, { onError: report });
  };
  return (
    <form className={shared.form} onSubmit={submit} aria-label={t("insider.raise.action")}>
      <Heading level={3}>{t("insider.raise.action")}</Heading>
      <p id={`${id}-hint`} className={shared.hint}>
        {t("insider.raise.hint")}
      </p>
      <div className={shared.grid}>
        <label>
          <span className={shared.label}>{t("insider.raise.level")}</span>
          <select
            className={shared.select}
            value={level}
            onChange={(e) => {
              const chosen = targets.find((target) => target === e.target.value);
              setLevel(chosen ?? "");
            }}
          >
            {targets.length > 1 ? <option value="">{t("insider.raise.choose")}</option> : null}
            {targets.map((target) => (
              <option key={target} value={target}>
                {t(`insider.classification.${target}`)}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={shared.label}>{t("insider.raise.note")}</span>
          <input
            className={shared.input}
            value={note}
            maxLength={2000}
            aria-describedby={`${id}-hint`}
            onChange={(e) => setNote(e.target.value)}
          />
        </label>
      </div>
      {problem !== null ? (
        <p role="alert" className={shared.fieldError}>
          {problem}
        </p>
      ) : null}
      {raise.isError ? <Refusal error={raise.error} /> : null}
      <div className={shared.actions}>
        <Button type="submit" variant="primary" disabled={raise.isPending}>
          {raise.isPending ? t("insider.saving") : t("insider.raise.submit")}
        </Button>
      </div>
    </form>
  );
}
