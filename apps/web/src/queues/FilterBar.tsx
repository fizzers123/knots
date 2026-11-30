import {
  Classification,
  Priority,
  TicketStatusFilter,
  TicketType,
  type QueueKind,
  type SlaStatus,
} from "@vibesoar/contracts-ts";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import { useT } from "../i18n";
import { filterableTags, MIGRATED_HISTORY_TAG, type Tag } from "../tags/model";
import { tagName } from "../tags/TagChip";
import { bevelSunken, visuallyHidden } from "../styles/classes";
import { Button } from "../ui";
import { Disclosure } from "./Disclosure";
import { classificationLabel, priorityLabel, stateLabel, typeLabel } from "./labels";
import styles from "./QueuePage.module.css";
import type { Team, User, Workflow } from "./queries";
import { clearFilters, hasFilters, Q_MAX, Q_MIN, TESTING_TAG, type ListSearch } from "./search";

export interface FilterBarProps {
  search: ListSearch;
  onChange: (next: ListSearch, options?: { replace?: boolean }) => void;
  queueKind: QueueKind;
  teams: readonly Team[] | undefined;
  workflows: readonly Workflow[] | undefined;
  user: User | undefined;
  /** Display name of a user ID (the directory), else the ID. */
  personName?: (userId: string) => string;
  /** The tag catalog; `undefined` while loading, after a failure or for roles without it. */
  tags?: readonly Tag[] | undefined;
}

interface Option<T extends string> {
  value: T;
  label: string;
}

/** Typing settles for this long before the search goes to the URL and the API. */
export const SEARCH_DEBOUNCE_MS = 300;

function CheckboxMenu<T extends string>({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: readonly Option<T>[];
  selected: readonly T[];
  onChange: (next: T[]) => void;
}) {
  const t = useT();
  const id = useId();
  const toggle = (value: T, checked: boolean) =>
    onChange(
      checked
        ? options.map((o) => o.value).filter((v) => v === value || selected.includes(v))
        : selected.filter((v) => v !== value),
    );
  return (
    <Disclosure
      label={label}
      {...(selected.length > 0
        ? { summary: t("queues.filter.selected", { count: selected.length }) }
        : {})}
    >
      {options.length === 0 && <p className={styles.muted}>{t("queues.filter.noOptions")}</p>}
      {options.map((option, index) => (
        <div key={option.value} className={styles.check}>
          <input
            id={`${id}-${index}`}
            type="checkbox"
            checked={selected.includes(option.value)}
            onChange={(event) => toggle(option.value, event.currentTarget.checked)}
          />
          <label htmlFor={`${id}-${index}`}>{option.label}</label>
        </div>
      ))}
    </Disclosure>
  );
}

/** Options in a fixed order, plus selected values the list does not know (from a link). */
function withSelected<T extends string>(
  options: Option<T>[],
  selected: readonly T[],
  label: (value: T) => string,
): Option<T>[] {
  const known = new Set(options.map((o) => o.value));
  return [
    ...options,
    ...selected.filter((v) => !known.has(v)).map((value) => ({ value, label: label(value) })),
  ];
}

/** States of the workflows of the chosen types (all workflows when none is chosen). */
function stateOptions(workflows: readonly Workflow[] | undefined, types: readonly TicketType[]) {
  const states: string[] = [];
  for (const workflow of workflows ?? []) {
    if (types.length > 0 && !workflow.ticketTypes.some((type) => types.includes(type))) continue;
    for (const state of workflow.states) if (!states.includes(state)) states.push(state);
  }
  return states;
}

/** Breached and at risk are what analysts filter for; "on track" only arrives by link. */
const ANALYST_SLA_FILTERS = ["breached", "at_risk"] as const;

/**
 * The assignees after "me": the members of the teams, then a value from a link that is
 * neither of them.
 */
function otherAssignees(
  teams: readonly Team[] | undefined,
  userId: string | undefined,
  linkedAssignee: string | undefined,
): string[] {
  const members = [...new Set((teams ?? []).flatMap((team) => team.members))].sort();
  const assignees = members.filter((member) => member !== userId);
  if (
    linkedAssignee !== undefined &&
    linkedAssignee !== userId &&
    !assignees.includes(linkedAssignee)
  ) {
    assignees.push(linkedAssignee);
  }
  return assignees;
}

/** Hiding test items again drops a `testing` filter: the API refuses it. */
function withoutTestingTag(tags: readonly string[]): string[] {
  return tags.filter((value) => value !== TESTING_TAG);
}

interface Sender {
  /** The last search this field sent (for the timer, which must not read stale state). */
  committed: { current: string };
  onCommit: { current: (q: string | undefined) => void };
  /** Mirrors `committed` as state, for the render that compares it with the URL. */
  setSent: (q: string) => void;
}

/** Sends `text` once it is a valid search (or empty) and differs from the last one. */
function settle(text: string, { committed, onCommit, setSent }: Sender) {
  const trimmed = text.trim();
  const next = trimmed.length >= Q_MIN ? trimmed : "";
  if (next === committed.current) return;
  committed.current = next;
  setSent(next);
  onCommit.current(next === "" ? undefined : next);
}

/**
 * A link, Back or "Clear filters" changes the URL: the field shows what the URL says. The
 * URL catching up with this field's own search leaves the draft alone, so typing that went
 * on meanwhile is kept.
 */
function SearchField({
  value,
  onCommit,
}: {
  value: string | undefined;
  onCommit: (q: string | undefined) => void;
}) {
  const t = useT();
  const id = useId();
  const [draft, setDraft] = useState(value ?? "");
  const [shown, setShown] = useState(value);
  const [sent, setSent] = useState(value ?? "");
  const committed = useRef(value ?? "");
  const latestCommit = useRef(onCommit);

  if (value !== shown) {
    setShown(value);
    const changedElsewhere = (value ?? "") !== sent;
    if (changedElsewhere) {
      setSent(value ?? "");
      setDraft(value ?? "");
    }
  }

  useEffect(() => {
    latestCommit.current = onCommit;
    committed.current = value ?? "";
  });

  useEffect(() => {
    const timer = window.setTimeout(
      () => settle(draft, { committed, onCommit: latestCommit, setSent }),
      SEARCH_DEBOUNCE_MS,
    );
    return () => window.clearTimeout(timer);
  }, [draft]);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    settle(draft, { committed, onCommit: latestCommit, setSent });
  };

  return (
    <form className={styles.searchForm} onSubmit={onSubmit}>
      <label htmlFor={id} className={visuallyHidden}>
        {t("queues.filter.search")}
      </label>
      <input
        id={id}
        type="search"
        className={`${bevelSunken} ${styles.input}`}
        value={draft}
        maxLength={Q_MAX}
        placeholder={t("queues.filter.search")}
        aria-describedby={`${id}-hint`}
        onChange={(event) => setDraft(event.currentTarget.value)}
      />
      <span id={`${id}-hint`} className={visuallyHidden}>
        {t("queues.filter.searchHint", { min: Q_MIN })}
      </span>
    </form>
  );
}

/**
 * The filter bar of the work item list: Open / Closed / All, type, state, priority, team,
 * assignee, classification and a text search. Every change goes to the URL (search.ts), so
 * the parent only passes the current view and a change handler. The tag options are the
 * team tags, `migrated-history`, and `testing` only while test items are shown.
 */
export function FilterBar({
  search,
  onChange,
  queueKind,
  teams,
  workflows,
  user,
  personName = (userId) => userId,
  tags,
}: FilterBarProps) {
  const t = useT();
  const id = useId();
  const tagLabel = (value: string) => {
    const known = tags?.find((tag) => tag.id === value);
    return tagName(t, {
      id: value,
      label: known?.label,
      system: value === TESTING_TAG || value === MIGRATED_HISTORY_TAG,
    });
  };
  const systemTags = [MIGRATED_HISTORY_TAG, ...(search.includeTesting ? [TESTING_TAG] : [])];
  const anyTagOptions = withSelected(
    [
      ...systemTags.map((value) => ({ value, label: tagLabel(value) })),
      ...filterableTags(tags).map((tag) => ({ value: tag.id, label: tag.label })),
    ],
    search.tag,
    tagLabel,
  );
  const noneTagOptions = withSelected(
    [
      { value: MIGRATED_HISTORY_TAG, label: tagLabel(MIGRATED_HISTORY_TAG) },
      ...filterableTags(tags).map((tag) => ({ value: tag.id, label: tag.label })),
    ],
    search.excludeTag,
    tagLabel,
  );
  const showTags = tags !== undefined || search.tag.length > 0 || search.excludeTag.length > 0;
  const set = (patch: Partial<ListSearch>, options?: { replace?: boolean }) =>
    onChange({ ...search, ...patch }, options);

  const typeOptions = Object.values(TicketType).map((value) => ({
    value,
    label: typeLabel(t, value),
  }));
  const priorityOptions = Object.values(Priority).map((value) => ({
    value,
    label: priorityLabel(t, value),
  }));
  const classificationOptions = Object.values(Classification).map((value) => ({
    value,
    label: classificationLabel(t, value),
  }));
  const slaOptions = withSelected<SlaStatus>(
    ANALYST_SLA_FILTERS.map((value) => ({
      value,
      label: t(`queues.slaStatus.${value}`),
    })),
    search.sla,
    (value) => t(`queues.slaStatus.${value}`),
  );
  const states = withSelected(
    stateOptions(workflows, search.type).map((value) => ({ value, label: stateLabel(t, value) })),
    search.state,
    (value) => stateLabel(t, value),
  );
  const teamOptions = withSelected(
    (teams ?? []).map((team) => ({ value: team.id, label: team.name })),
    search.team,
    (value) => value,
  );

  const assignees = otherAssignees(teams, user?.id, search.assignee);
  const queueFixesAssignee = queueKind === "assigned_to_me";
  const showAssignee = !queueFixesAssignee;

  return (
    <section className={styles.filters} aria-labelledby={`${id}-label`}>
      <h3 id={`${id}-label`} className={visuallyHidden}>
        {t("queues.filter.label")}
      </h3>
      <fieldset className={styles.segmented}>
        <legend className={visuallyHidden}>{t("queues.filter.status")}</legend>
        {Object.values(TicketStatusFilter).map((status) => (
          <span key={status} className={styles.segment}>
            <input
              id={`${id}-status-${status}`}
              type="radio"
              name={`${id}-status`}
              value={status}
              checked={search.status === status}
              onChange={() => set({ status })}
            />
            <label htmlFor={`${id}-status-${status}`}>{t(`queues.filter.status.${status}`)}</label>
          </span>
        ))}
      </fieldset>

      <SearchField
        value={search.q}
        onCommit={(q) => onChange(qPatch(search, q), { replace: true })}
      />

      <div className={styles.filterMenus}>
        <CheckboxMenu
          label={t("queues.filter.type")}
          options={typeOptions}
          selected={search.type}
          onChange={(type) => {
            const statesOfChosenTypes = stateOptions(workflows, type);
            set({
              type,
              state:
                workflows === undefined
                  ? search.state
                  : search.state.filter((s) => statesOfChosenTypes.includes(s)),
            });
          }}
        />
        <CheckboxMenu
          label={t("queues.filter.sla")}
          options={slaOptions}
          selected={search.sla}
          onChange={(sla) => set({ sla })}
        />
        <CheckboxMenu
          label={t("queues.filter.state")}
          options={states}
          selected={search.state}
          onChange={(state) => set({ state })}
        />
        <CheckboxMenu
          label={t("queues.filter.priority")}
          options={priorityOptions}
          selected={search.priority}
          onChange={(priority) => set({ priority })}
        />
        <CheckboxMenu
          label={t("queues.filter.team")}
          options={teamOptions}
          selected={search.team}
          onChange={(team) => set({ team })}
        />
        <CheckboxMenu
          label={t("queues.filter.classification")}
          options={classificationOptions}
          selected={search.classification}
          onChange={(classification) => set({ classification })}
        />
        {showTags && (
          <CheckboxMenu
            label={t("tags.filter.any")}
            options={anyTagOptions}
            selected={search.tag}
            onChange={(tag) =>
              set({ tag, excludeTag: search.excludeTag.filter((value) => !tag.includes(value)) })
            }
          />
        )}
        {showTags && (
          <CheckboxMenu
            label={t("tags.filter.none")}
            options={noneTagOptions}
            selected={search.excludeTag}
            onChange={(excludeTag) =>
              set({ excludeTag, tag: search.tag.filter((value) => !excludeTag.includes(value)) })
            }
          />
        )}
        <span className={styles.switchField}>
          <input
            id={`${id}-testing`}
            type="checkbox"
            role="switch"
            checked={search.includeTesting}
            aria-describedby={`${id}-testing-hint`}
            onChange={(event) => {
              const includeTesting = event.currentTarget.checked;
              set({
                includeTesting,
                tag: includeTesting ? search.tag : withoutTestingTag(search.tag),
              });
            }}
          />
          <label htmlFor={`${id}-testing`}>{t("tags.filter.showTesting")}</label>
          <span id={`${id}-testing-hint`} className={visuallyHidden}>
            {t("tags.filter.showTestingHint")}
          </span>
        </span>
        {showAssignee && (
          <span className={styles.selectField}>
            <label htmlFor={`${id}-assignee`}>{t("queues.filter.assignee")}</label>
            <select
              id={`${id}-assignee`}
              className={`${bevelSunken} ${styles.select}`}
              value={search.assignee ?? ""}
              onChange={(event) => {
                const value = event.currentTarget.value;
                onChange(assigneePatch(search, value === "" ? undefined : value));
              }}
            >
              <option value="">{t("queues.filter.assignee.any")}</option>
              {user !== undefined && (
                <option value={user.id}>{t("queues.filter.assignee.me", { id: user.id })}</option>
              )}
              {assignees.map((member) => (
                <option key={member} value={member}>
                  {personName(member)}
                </option>
              ))}
            </select>
          </span>
        )}
        {hasFilters(search) && (
          <Button size="small" onClick={() => onChange(clearFilters(search))}>
            {t("queues.filter.clear")}
          </Button>
        )}
      </div>
    </section>
  );
}

function qPatch(search: ListSearch, q: string | undefined): ListSearch {
  const next = { ...search };
  if (q === undefined) delete next.q;
  else next.q = q;
  return next;
}

function assigneePatch(search: ListSearch, assignee: string | undefined): ListSearch {
  const next = { ...search };
  if (assignee === undefined) delete next.assignee;
  else next.assignee = assignee;
  return next;
}
