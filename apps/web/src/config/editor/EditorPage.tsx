import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import { useId, useMemo, useState, type ReactNode } from "react";

import { useT } from "../../i18n";
import { versionQueryOptions, versionsQueryOptions, type ConfigVersionDetail } from "../api";
import styles from "../Config.module.css";
import { ConfigGate, ErrorNotice, Loading, ShortSha, VersionLink, VersionStatus } from "../parts";
import { parseDomain } from "../paths";
import { failuresOf, proposalErrorKey, useProposeChange, type ProposalResult } from "./api";
import { hunks, lineDiff } from "./diff";
import editorStyles from "./Editor.module.css";
import {
  APPROVER_SCOPES,
  approvalsView,
  attributesView,
  CAPABILITIES,
  DOCUMENTS,
  documentName,
  documentPath,
  grantPath,
  ROLES,
  rolesView,
  SCOPES,
  setClaim,
  setGrant,
  setNeedToKnow,
  setRoleSet,
  setSteps,
  setTeam,
  stepsPath,
  TICKET_TYPES,
  toggled,
  type DocumentName,
  type GrantTable,
  type Step,
  type StepSubject,
  type Team,
  type Texts,
} from "./model";
import { joinLines, splitLines, YamlEditError } from "./yaml";

const MESSAGE_MIN = 10;
const MESSAGE_MAX = 500;
/** Control characters, as the contract refuses them (one paragraph of plain text). */
const CONTROL = /[\p{Cc}]/u;

function normalised(text: string): string {
  return joinLines(splitLines(text));
}

interface Base {
  version: number;
  commitSha: string;
  status: ConfigVersionDetail["version"]["status"];
  texts: Texts;
}

function baseOf(detail: ConfigVersionDetail, domain: ConfigDomainId): Base | undefined {
  const commitSha = detail.version.commitSha;
  if (commitSha == null) return undefined;
  const texts: Partial<Record<DocumentName, string>> = {};
  for (const document of detail.documents ?? []) {
    const name = documentName(domain, document.path);
    if (name !== undefined) texts[name] = normalised(document.text);
  }
  const { roles, approvals, activation, attributes } = texts;
  if (
    roles === undefined ||
    approvals === undefined ||
    activation === undefined ||
    attributes === undefined
  ) {
    return undefined;
  }
  return {
    version: detail.version.version,
    commitSha,
    status: detail.version.status,
    texts: { roles, approvals, activation, attributes },
  };
}

/** The editor reads every document it shows; one it cannot read is changed in git. */
function readable(texts: Texts): boolean {
  try {
    rolesView(texts.roles);
    approvalsView(texts.approvals);
    attributesView(texts.attributes);
    return true;
  } catch (error) {
    if (error instanceof YamlEditError) return false;
    throw error;
  }
}

interface Selected {
  table: GrantTable;
  role: string;
  column: string;
}

function GrantMatrix({
  table,
  texts,
  base,
  refused,
  onSelect,
}: {
  table: GrantTable;
  texts: Texts;
  base: Texts;
  refused: ReadonlySet<string>;
  onSelect: (selected: Selected) => void;
}) {
  const t = useT();
  const view = rolesView(texts.roles);
  const before = rolesView(base.roles);
  const columns = table === "actions" ? view.actions : TICKET_TYPES;
  return (
    <div className={styles.tableWrap}>
      <table className={`${styles.table} ${styles.matrix}`}>
        <caption className={styles.caption}>
          {t(table === "actions" ? "config.editor.matrix.caption" : "config.editor.reads.caption")}
        </caption>
        <thead>
          <tr>
            <th scope="col">
              {t(table === "actions" ? "config.editor.column.action" : "config.editor.column.type")}
            </th>
            {view.roles.map((role) => (
              <th scope="col" key={role} className={styles.mono}>
                {role}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {columns.map((column) => (
            <tr key={column}>
              <th scope="row" className={styles.mono}>
                {column}
              </th>
              {view.roles.map((role) => {
                const grant = view.grant(role, table, column);
                const changed = before.grant(role, table, column).scope !== grant.scope;
                const isRefused = refused.has(grantPath(role, table, column));
                const value = grant.scope ?? t("config.editor.cell.notGranted");
                return (
                  <td key={role}>
                    <button
                      type="button"
                      className={editorStyles.cellButton}
                      data-inherited={grant.own === undefined && grant.scope !== undefined}
                      data-changed={changed}
                      data-refused={isRefused}
                      aria-label={t("config.editor.cell.label", { role, column, value })}
                      onClick={() => onSelect({ table, role, column })}
                    >
                      {grant.scope ?? t("config.editor.cell.none")}
                      {changed ? (
                        <span className={editorStyles.flag}>{t("config.editor.cell.changed")}</span>
                      ) : null}
                      {isRefused ? (
                        <span className={editorStyles.flagDanger}>
                          {t("config.editor.cell.refused")}
                        </span>
                      ) : null}
                    </button>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function GrantForm({
  selected,
  texts,
  onApply,
  onClose,
}: {
  selected: Selected;
  texts: Texts;
  onApply: (scope: string | null) => void;
  onClose: () => void;
}) {
  const t = useT();
  const id = useId();
  const view = rolesView(texts.roles);
  const grant = view.grant(selected.role, selected.table, selected.column);
  const [scope, setScope] = useState(grant.scope ?? "");
  const inherited = grant.own === undefined && grant.from !== undefined;
  const note =
    grant.own !== undefined
      ? t("config.editor.grant.own")
      : grant.from !== undefined
        ? t("config.editor.grant.inherited", { role: grant.from })
        : t("config.editor.grant.denied");
  const apply = () => {
    const value = scope === "" ? null : scope;
    if (inherited && value === grant.scope) return onClose();
    onApply(value);
  };
  return (
    <fieldset className={`${styles.fieldset} ${styles.panel}`}>
      <legend>
        {t("config.editor.grant.legend", { role: selected.role, column: selected.column })}
      </legend>
      <p id={`${id}-note`} className={styles.muted}>
        {note}
      </p>
      <div className={styles.field}>
        <label htmlFor={`${id}-scope`}>{t("config.editor.grant.scope")}</label>
        <select
          id={`${id}-scope`}
          className={styles.select}
          value={scope}
          aria-describedby={`${id}-note`}
          onChange={(event) => setScope(event.target.value)}
        >
          <option value="" disabled={inherited}>
            {grant.own !== undefined
              ? t("config.editor.grant.removeOwn")
              : t("config.editor.grant.none")}
          </option>
          {SCOPES.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.actions}>
        <button type="button" className={`${styles.button} ${styles.primary}`} onClick={apply}>
          {t("config.editor.apply")}
        </button>
        <button type="button" className={styles.button} onClick={onClose}>
          {t("config.editor.close")}
        </button>
      </div>
    </fieldset>
  );
}

function subjectLabel(subject: StepSubject, t: ReturnType<typeof useT>): string {
  const [area, name] = subject.path;
  if (area === "requests" && name !== undefined) {
    return t("config.editor.steps.subject.requests", { type: name });
  }
  return t(`config.editor.steps.subject.${subject.path.join(".")}`);
}

function stepText(step: Step, t: ReturnType<typeof useT>): string {
  const who = typeof step.roles === "string" ? step.roles : step.roles.join(", ");
  return `${who} (${t(`config.editor.steps.scope.${step.scope}`)})`;
}

function StepsForm({
  subject,
  texts,
  onApply,
  onClose,
}: {
  subject: StepSubject;
  texts: Texts;
  onApply: (steps: Step[]) => void;
  onClose: () => void;
}) {
  const t = useT();
  const id = useId();
  const view = approvalsView(texts.approvals);
  const [steps, setStepsState] = useState<Step[]>(() => view.steps(subject));
  const setNames = Object.keys(view.roleSets);
  const update = (index: number, change: Partial<Step>) =>
    setStepsState(steps.map((step, i) => (i === index ? { ...step, ...change } : step)));
  const label = subjectLabel(subject, t);
  return (
    <fieldset className={`${styles.fieldset} ${styles.panel}`}>
      <legend>{t("config.editor.steps.legend", { subject: label })}</legend>
      {steps.map((step, index) => {
        const listed = typeof step.roles === "string" ? undefined : step.roles;
        const n = index + 1;
        return (
          <div key={index} className={editorStyles.stepRow}>
            <span className={styles.label}>{t("config.editor.steps.step", { n })}</span>
            <div className={styles.field}>
              <label htmlFor={`${id}-roles-${n}`}>{t("config.editor.steps.roles")}</label>
              <select
                id={`${id}-roles-${n}`}
                className={styles.select}
                value={listed === undefined ? (step.roles as string) : ""}
                onChange={(event) => update(index, { roles: event.target.value })}
              >
                {listed !== undefined ? (
                  <option value="">
                    {t("config.editor.steps.listed", { roles: listed.join(", ") })}
                  </option>
                ) : null}
                {setNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            <div className={styles.field}>
              <label htmlFor={`${id}-scope-${n}`}>{t("config.editor.steps.scope")}</label>
              <select
                id={`${id}-scope-${n}`}
                className={styles.select}
                value={step.scope}
                onChange={(event) => update(index, { scope: event.target.value })}
              >
                {APPROVER_SCOPES.map((scope) => (
                  <option key={scope} value={scope}>
                    {t(`config.editor.steps.scope.${scope}`)}
                  </option>
                ))}
              </select>
            </div>
            {subject.single ? null : (
              <button
                type="button"
                className={styles.button}
                onClick={() => setStepsState(steps.filter((_, i) => i !== index))}
              >
                {t("config.editor.steps.remove", { n })}
              </button>
            )}
          </div>
        );
      })}
      <div className={styles.actions}>
        {subject.single || setNames[0] === undefined ? null : (
          <button
            type="button"
            className={styles.button}
            onClick={() => setStepsState([...steps, { roles: setNames[0] ?? "", scope: "any" }])}
          >
            {t("config.editor.steps.add")}
          </button>
        )}
        <button
          type="button"
          className={`${styles.button} ${styles.primary}`}
          onClick={() => onApply(steps)}
        >
          {t("config.editor.apply")}
        </button>
        <button type="button" className={styles.button} onClick={onClose}>
          {t("config.editor.close")}
        </button>
      </div>
    </fieldset>
  );
}

type Edit = (name: DocumentName, edit: () => string) => void;

function Approvals({
  texts,
  refused,
  onEdit,
}: {
  texts: Texts;
  refused: ReadonlySet<string>;
  onEdit: Edit;
}) {
  const t = useT();
  const view = approvalsView(texts.approvals);
  const [editing, setEditing] = useState<StepSubject | undefined>();
  return (
    <>
      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <caption className={styles.caption}>{t("config.editor.steps.caption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("config.editor.steps.subject")}</th>
              <th scope="col">{t("config.editor.steps.steps")}</th>
              <th scope="col">
                <span className={editorStyles.visuallyHidden}>{t("config.editor.edit")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {view.subjects.map((subject) => {
              const key = subject.path.join(".");
              const steps = view.steps(subject);
              const label = subjectLabel(subject, t);
              const isRefused = [...refused].some((p) => p.startsWith(stepsPath(subject)));
              return (
                <tr key={key}>
                  <th scope="row">{label}</th>
                  <td>
                    {steps.length === 0
                      ? t("config.editor.steps.noSteps")
                      : steps.map((step) => stepText(step, t)).join(" → ")}
                    {isRefused ? (
                      <span className={editorStyles.flagDanger}>
                        {t("config.editor.cell.refused")}
                      </span>
                    ) : null}
                  </td>
                  <td>
                    <button
                      type="button"
                      className={styles.button}
                      aria-label={`${t("config.editor.edit")}: ${label}`}
                      onClick={() => setEditing(subject)}
                    >
                      {t("config.editor.edit")}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {editing === undefined ? null : (
        <StepsForm
          key={editing.path.join(".")}
          subject={editing}
          texts={texts}
          onApply={(steps) => {
            onEdit(DOCUMENTS.approvals, () => setSteps(texts.approvals, editing, steps));
            setEditing(undefined);
          }}
          onClose={() => setEditing(undefined)}
        />
      )}
      <h3 className={styles.h}>{t("config.editor.section.roleSets")}</h3>
      {Object.entries(view.roleSets).map(([name, roles]) => (
        <ChoiceForm
          key={`${name}:${roles.join(",")}`}
          legend={t("config.editor.roleSet.legend", { name })}
          choices={ROLES}
          chosen={roles}
          onApply={(values) =>
            onEdit(DOCUMENTS.approvals, () => setRoleSet(texts.approvals, name, values))
          }
        />
      ))}
    </>
  );
}

function ChoiceForm({
  legend,
  choices,
  chosen,
  onApply,
}: {
  legend: string;
  choices: readonly string[];
  chosen: readonly string[];
  onApply: (values: string[]) => void;
}) {
  const t = useT();
  const id = useId();
  const [values, setValues] = useState<string[]>([...chosen]);
  return (
    <fieldset className={styles.fieldset}>
      <legend>{legend}</legend>
      <div className={styles.choices}>
        {choices.map((choice) => (
          <label key={choice} className={styles.checkboxField} htmlFor={`${id}-${choice}`}>
            <input
              id={`${id}-${choice}`}
              type="checkbox"
              checked={values.includes(choice)}
              onChange={(event) => setValues(toggled(values, choice, event.target.checked))}
            />
            <span className={styles.mono}>{choice}</span>
          </label>
        ))}
      </div>
      <button
        type="button"
        className={styles.button}
        aria-label={`${t("config.editor.apply")}: ${legend}`}
        onClick={() => onApply(values)}
      >
        {t("config.editor.apply")}
      </button>
    </fieldset>
  );
}

function TeamForm({ team, onApply }: { team: Team; onApply: (team: Team) => void }) {
  const t = useT();
  const id = useId();
  const [capability, setCapability] = useState(team.capability);
  const [groups, setGroups] = useState(team.idpGroups.join(", "));
  const legend = t("config.editor.teams.legend", { id: team.id });
  return (
    <fieldset className={styles.fieldset}>
      <legend>{legend}</legend>
      <div className={styles.field}>
        <label htmlFor={`${id}-capability`}>{t("config.editor.teams.capability")}</label>
        <select
          id={`${id}-capability`}
          className={styles.select}
          value={capability}
          onChange={(event) => setCapability(event.target.value)}
        >
          {CAPABILITIES.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
      </div>
      <div className={styles.field}>
        <label htmlFor={`${id}-groups`}>{t("config.editor.teams.idpGroups")}</label>
        <input
          id={`${id}-groups`}
          className={styles.input}
          value={groups}
          aria-describedby={`${id}-groups-hint`}
          onChange={(event) => setGroups(event.target.value)}
        />
        <p id={`${id}-groups-hint`} className={styles.muted}>
          {t("config.editor.teams.idpGroups.hint")}
        </p>
      </div>
      <button
        type="button"
        className={styles.button}
        aria-label={`${t("config.editor.apply")}: ${legend}`}
        onClick={() =>
          onApply({
            ...team,
            capability,
            idpGroups: groups
              .split(",")
              .map((group) => group.trim())
              .filter((group) => group !== ""),
          })
        }
      >
        {t("config.editor.apply")}
      </button>
    </fieldset>
  );
}

function Attributes({ texts, onEdit }: { texts: Texts; onEdit: Edit }) {
  const t = useT();
  const id = useId();
  const view = attributesView(texts.attributes);
  const [claim, setClaimValue] = useState(view.claim);
  const teamIds = view.teams.map((team) => team.id);
  const change = (edit: () => string) => onEdit(DOCUMENTS.attributes, edit);
  return (
    <>
      {view.needToKnow.map((ntk) => (
        <div key={`${ntk.topic}:${ntk.roles.join(",")}:${ntk.grantedToTeams.join(",")}`}>
          <ChoiceForm
            legend={`${t("config.editor.ntk.legend", { topic: ntk.topic })}: ${t("config.editor.ntk.teams")}`}
            choices={teamIds}
            chosen={ntk.grantedToTeams}
            onApply={(values) =>
              change(() => setNeedToKnow(texts.attributes, ntk.topic, "grantedToTeams", values))
            }
          />
          <ChoiceForm
            legend={`${t("config.editor.ntk.legend", { topic: ntk.topic })}: ${t("config.editor.ntk.roles")}`}
            choices={ROLES}
            chosen={ntk.roles}
            onApply={(values) =>
              change(() => setNeedToKnow(texts.attributes, ntk.topic, "roles", values))
            }
          />
        </div>
      ))}
      <div className={styles.field}>
        <label htmlFor={`${id}-claim`}>{t("config.editor.claim.label")}</label>
        <input
          id={`${id}-claim`}
          className={styles.input}
          value={claim}
          onChange={(event) => setClaimValue(event.target.value)}
        />
        <button
          type="button"
          className={styles.button}
          aria-label={`${t("config.editor.apply")}: ${t("config.editor.claim.label")}`}
          onClick={() => change(() => setClaim(texts.attributes, claim.trim()))}
        >
          {t("config.editor.apply")}
        </button>
      </div>
      {view.teams.map((team) => (
        <TeamForm
          key={`${team.id}:${team.capability}:${team.idpGroups.join(",")}`}
          team={team}
          onApply={(next) => change(() => setTeam(texts.attributes, next))}
        />
      ))}
    </>
  );
}

function messageProblem(message: string): string | undefined {
  const trimmed = message.trim();
  if (CONTROL.test(message)) return "config.editor.message.control";
  if (trimmed.length < MESSAGE_MIN) return "config.editor.message.short";
  if (trimmed.length > MESSAGE_MAX) return "config.editor.message.long";
  return undefined;
}

function DocumentDiff({ path, before, after }: { path: string; before: string; after: string }) {
  const t = useT();
  const lines = hunks(lineDiff(before, after));
  return (
    <section aria-label={t("config.editor.review.diff", { path })}>
      <h3 className={`${styles.h} ${styles.mono}`}>{path}</h3>
      <pre className={`${styles.diff} ${styles.mono}`}>
        {lines.map((line, index) =>
          line === null ? (
            <span key={index} className={styles.lineHunk}>
              {t("config.editor.review.gap")}
            </span>
          ) : (
            <span
              key={index}
              className={
                line.kind === "add"
                  ? styles.lineAdd
                  : line.kind === "remove"
                    ? styles.lineRemove
                    : styles.lineContext
              }
            >
              {`${line.kind === "add" ? "+" : line.kind === "remove" ? "-" : " "} ${line.text}`}
            </span>
          ),
        )}
      </pre>
    </section>
  );
}

function ResultNotice({ result, domain }: { result: ProposalResult; domain: ConfigDomainId }) {
  const t = useT();
  if (result.outcome === "refused") {
    const failures = failuresOf(result);
    return (
      <div className={styles.alert} role="alert">
        <p>{t("config.editor.result.refused")}</p>
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("config.editor.failures.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("config.editor.failures.where")}</th>
                <th scope="col">{t("config.editor.failures.reason")}</th>
                <th scope="col">{t("config.editor.failures.guardrail")}</th>
              </tr>
            </thead>
            <tbody>
              {failures.map((failure, index) => (
                <tr key={index}>
                  <td className={styles.mono}>
                    {failure.path ?? t("config.editor.failures.case", { id: failure.caseId ?? "" })}
                  </td>
                  <td className={styles.mono}>{failure.reason}</td>
                  <td>{failure.guardrail ?? t("config.none")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }
  if (result.outcome === "merge_request") {
    return (
      <p className={styles.notice} role="status">
        {t("config.editor.result.mergeRequest", { iid: result.mergeRequestIid ?? 0 })}
      </p>
    );
  }
  const version = result.version;
  return (
    <div className={styles.notice} role="status">
      <p>
        {t("config.editor.result.committed", {
          version: version?.version ?? 0,
          status:
            version === undefined || version === null ? "" : t(`config.status.${version.status}`),
        })}
      </p>
      <p>
        {t("config.editor.result.commit")} <ShortSha sha={result.commitSha} />
        {version === undefined || version === null ? null : (
          <>
            {" "}
            <VersionLink domain={domain} version={version.version} />
          </>
        )}
      </p>
    </div>
  );
}

function Section({
  title,
  intro,
  children,
}: {
  title: string;
  intro?: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className={styles.panel} aria-labelledby={id}>
      <h2 id={id} className={styles.h}>
        {title}
      </h2>
      {intro === undefined ? null : <p className={styles.muted}>{intro}</p>}
      {children}
    </section>
  );
}

function Workspace({
  domain,
  base,
  result,
  onResult,
}: {
  domain: ConfigDomainId;
  base: Base;
  result: ProposalResult | undefined;
  onResult: (result: ProposalResult | undefined) => void;
}) {
  const t = useT();
  const id = useId();
  const [texts, setTexts] = useState<Texts>(base.texts);
  const [selected, setSelected] = useState<Selected | undefined>();
  const [message, setMessage] = useState("");
  const [touched, setTouched] = useState(false);
  const [problem, setProblem] = useState<string | undefined>();
  const propose = useProposeChange();

  const changed = (Object.values(DOCUMENTS) as DocumentName[]).filter(
    (name) => texts[name] !== base.texts[name],
  );
  const refused = useMemo(
    () =>
      new Set(
        result?.outcome === "refused"
          ? failuresOf(result).flatMap((failure) => (failure.path == null ? [] : [failure.path]))
          : [],
      ),
    [result],
  );
  /** One edit of one document; YAML the editor cannot rewrite is refused, not guessed. */
  const onEdit: Edit = (name, edit) => {
    try {
      const text = edit();
      setProblem(undefined);
      setTexts((current) => ({ ...current, [name]: text }));
    } catch (error) {
      if (error instanceof YamlEditError) setProblem("config.editor.unsupported");
      else throw error;
    }
  };
  const applyGrant = (scope: string | null) => {
    if (selected === undefined) return;
    onEdit(DOCUMENTS.roles, () =>
      setGrant(texts.roles, selected.role, selected.table, selected.column, scope),
    );
    setSelected(undefined);
  };
  const messageError = messageProblem(message);
  const submit = () => {
    setTouched(true);
    if (messageError !== undefined || changed.length === 0) return;
    onResult(undefined);
    propose.mutate(
      {
        domain,
        body: {
          baseCommitSha: base.commitSha,
          documents: changed.map((name) => ({
            path: documentPath(domain, name),
            text: texts[name],
          })),
          commitMessage: message.trim(),
        },
      },
      { onSuccess: onResult },
    );
  };

  return (
    <>
      <p className={styles.muted}>
        {t("config.editor.base", { version: base.version })} <ShortSha sha={base.commitSha} />{" "}
        {t("config.editor.base.status")} <VersionStatus status={base.status} />
      </p>
      {problem === undefined ? null : (
        <p className={styles.alert} role="alert">
          {t(problem)}
        </p>
      )}
      <Section
        title={t("config.editor.section.actions")}
        intro={t("config.editor.section.actions.intro")}
      >
        <GrantMatrix
          table="actions"
          texts={texts}
          base={base.texts}
          refused={refused}
          onSelect={setSelected}
        />
        {selected?.table === "actions" ? (
          <GrantForm
            key={`${selected.role}:${selected.column}`}
            selected={selected}
            texts={texts}
            onApply={applyGrant}
            onClose={() => setSelected(undefined)}
          />
        ) : null}
      </Section>
      <Section
        title={t("config.editor.section.reads")}
        intro={t("config.editor.section.reads.intro")}
      >
        <GrantMatrix
          table="readByTicketType"
          texts={texts}
          base={base.texts}
          refused={refused}
          onSelect={setSelected}
        />
        {selected?.table === "readByTicketType" ? (
          <GrantForm
            key={`${selected.role}:${selected.column}`}
            selected={selected}
            texts={texts}
            onApply={applyGrant}
            onClose={() => setSelected(undefined)}
          />
        ) : null}
      </Section>
      <Section
        title={t("config.editor.section.approvals")}
        intro={t("config.editor.section.approvals.intro")}
      >
        <Approvals texts={texts} refused={refused} onEdit={onEdit} />
      </Section>
      <Section title={t("config.editor.section.attributes")}>
        <Attributes texts={texts} onEdit={onEdit} />
      </Section>
      <Section title={t("config.editor.section.review")}>
        {result === undefined ? null : <ResultNotice result={result} domain={domain} />}
        {propose.isError ? (
          <p className={styles.alert} role="alert">
            {t(proposalErrorKey(propose.error))}
          </p>
        ) : null}
        {changed.length === 0 ? (
          <p className={styles.muted}>{t("config.editor.review.none")}</p>
        ) : (
          <>
            <p>{t("config.editor.review.changed", { count: changed.length })}</p>
            {changed.map((name) => (
              <DocumentDiff
                key={name}
                path={documentPath(domain, name)}
                before={base.texts[name]}
                after={texts[name]}
              />
            ))}
          </>
        )}
        <div className={styles.field}>
          <label htmlFor={`${id}-message`}>{t("config.editor.message.label")}</label>
          <textarea
            id={`${id}-message`}
            className={styles.textarea}
            value={message}
            maxLength={MESSAGE_MAX}
            aria-required="true"
            aria-invalid={touched && messageError !== undefined}
            aria-describedby={`${id}-message-hint ${id}-message-count`}
            onChange={(event) => setMessage(event.target.value)}
            onBlur={() => setTouched(true)}
          />
          <p id={`${id}-message-hint`} className={styles.muted}>
            {t("config.editor.message.hint")}
          </p>
          <p id={`${id}-message-count`} className={styles.muted}>
            {t("config.editor.message.count", { count: message.trim().length })}
          </p>
          {touched && messageError !== undefined ? (
            <p className={styles.fieldError}>{t(messageError)}</p>
          ) : null}
        </div>
        <div className={styles.actions}>
          <button
            type="button"
            className={`${styles.button} ${styles.primary}`}
            disabled={changed.length === 0 || propose.isPending}
            onClick={submit}
          >
            {propose.isPending ? t("config.editor.proposing") : t("config.editor.propose")}
          </button>
          <button
            type="button"
            className={styles.button}
            disabled={changed.length === 0 || propose.isPending}
            onClick={() => {
              setTexts(base.texts);
              onResult(undefined);
              setProblem(undefined);
            }}
          >
            {t("config.editor.discard")}
          </button>
        </div>
      </Section>
    </>
  );
}

/**
 * The proposal's answer is kept here: a committed proposal is a new version, so the
 * workspace starts again from it, and the answer stays on the page. A new base (a proposal
 * was synced, or a sync after a refusal) starts a fresh form, keyed by its commit.
 */
function Editor({ domain }: { domain: ConfigDomainId }) {
  const t = useT();
  const [result, setResult] = useState<ProposalResult | undefined>();
  const versions = useQuery(versionsQueryOptions(domain));
  const newest = versions.data?.items.find((version) => version.commitSha != null);
  const detail = useQuery({
    ...versionQueryOptions(domain, newest?.version ?? 1),
    enabled: newest !== undefined,
  });
  if (versions.isPending) return <Loading />;
  if (versions.isError) return <ErrorNotice error={versions.error} />;
  if (newest === undefined) {
    return <p className={styles.notice}>{t("config.editor.noBase", { domain })}</p>;
  }
  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ErrorNotice error={detail.error} />;
  const base = baseOf(detail.data, domain);
  if (base === undefined) {
    return <p className={styles.notice}>{t("config.editor.noBase", { domain })}</p>;
  }
  if (!readable(base.texts)) {
    return <p className={styles.notice}>{t("config.editor.unsupported")}</p>;
  }
  return (
    <Workspace
      key={base.commitSha}
      domain={domain}
      base={base}
      result={result}
      onResult={setResult}
    />
  );
}

/**
 * /admin/access-config/$domain/editor: the matrix editor (CF-031, ADR 0017 C2). Platform
 * admins change a cell of the role × action matrix, a per-type read, approval steps, role
 * sets, teams and need-to-know in forms; every change is one line of the YAML a person
 * would write. Review shows the line diff; Propose commits it as the signed-in admin and
 * syncs it (the API decides everything again). A refusal lists its schema paths and case
 * ids, and the cells they name are marked. Everything is rendered as text, never HTML.
 */
export function EditorPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  return (
    <div className={styles.page}>
      <h1 className={styles.h1}>{t("config.editor.page.title")}</h1>
      <p className={styles.muted}>{t("config.editor.page.intro")}</p>
      <ConfigGate>
        {(access) =>
          access !== "manage" ? (
            <p role="alert" className={styles.notice}>
              {t("config.editor.forbidden")}
            </p>
          ) : domain === undefined ? (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          ) : (
            <Editor domain={domain} />
          )
        }
      </ConfigGate>
    </div>
  );
}
