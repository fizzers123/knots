import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { schemas, type HandoverItem, type HandoverItemKind } from "@vibesoar/contracts-ts";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import { MarkdownHtml } from "../activity";
import {
  DateTime,
  formatDateTime,
  fromLocalInputValue,
  TicketRef,
  toLocalInputValue,
  UserRef,
} from "../findings/shared";
import {
  errorCode,
  errorStatus,
  TICKET_ID_RE,
  type AssignmentGroup,
  type SessionUser,
} from "../findings/sharedApi";
import { useLocale, useT } from "../i18n";
import { bevelRaised, bevelSunken } from "../styles/classes";
import { assignmentGroupsQueryOptions, meQueryOptions } from "../ticket/queries";
import { Button, Chip, PageHeader, Window } from "../ui";
import {
  handoversQueryOptions,
  useAcknowledgeHandover,
  useCreateHandover,
  type ShiftHandover,
} from "./api";
import { NOTES_MAX_LENGTH, NotesEditor } from "./NotesEditor";
import { shiftRoutePaths, type HandoverSearch } from "./paths";
import styles from "./Shifts.module.css";

const HOUR = 3_600_000;
/** `shift_handover.*` with scope WORK: their own teams (vibesoar_policy). */
const TEAM_ROLES: ReadonlySet<string> = new Set(["analyst_l1", "analyst_l2", "incident_responder"]);
/** Every team: SOC leads (read, write, acknowledge) and auditors (read only). */
const GLOBAL_READERS: ReadonlySet<string> = new Set(["soc_lead", "auditor"]);
const ITEM_KINDS: readonly HandoverItemKind[] = ["open_case", "watch_item", "decision"];
const MANUAL_KINDS = ["watch_item", "decision"] as const;
type ManualKind = (typeof MANUAL_KINDS)[number];

export function readableTeams(
  user: SessionUser | undefined,
  groups: readonly AssignmentGroup[],
): AssignmentGroup[] {
  if (user === undefined) return [];
  if (user.roles.some((role) => GLOBAL_READERS.has(role))) return [...groups];
  if (!user.roles.some((role) => TEAM_ROLES.has(role))) return [];
  const own = new Set(user.groupIds ?? []);
  return groups.filter((group) => own.has(group.id));
}

/**
 * The team shown without `?team=`: the caller's own team first (a SOC lead in SOC L2 lands
 * on SOC L2, not on the first team by name), else the first team they may read.
 */
export function defaultTeam(
  user: SessionUser | undefined,
  teams: readonly AssignmentGroup[],
): string | undefined {
  const own = new Set(user?.groupIds ?? []);
  return (teams.find((group) => own.has(group.id)) ?? teams[0])?.id;
}

/** Mirrors `can(shift_handover.create)` and `can(shift_handover.acknowledge)`. */
export function mayWriteHandover(user: SessionUser | undefined, team: string): boolean {
  if (user === undefined) return false;
  if (user.roles.includes("soc_lead")) return true;
  return user.roles.some((role) => TEAM_ROLES.has(role)) && (user.groupIds ?? []).includes(team);
}

/** The author never acknowledges their own handover (`403 own_handover`). */
export function mayAcknowledge(user: SessionUser | undefined, handover: ShiftHandover): boolean {
  return (
    user !== undefined &&
    handover.author !== user.id &&
    (handover.acknowledgedBy ?? null) === null &&
    mayWriteHandover(user, handover.team)
  );
}

export function handoverErrorKey(error: unknown): string {
  const code = errorCode(error);
  if (code === "own_handover") return "shifts.error.ownHandover";
  if (code === "already_acknowledged") return "shifts.error.alreadyAcknowledged";
  if (errorStatus(error) === 422 || code === "validation_failed") return "shifts.error.invalid";
  if (errorStatus(error) === 403 || code === "forbidden") return "shifts.error.forbidden";
  return "shifts.error.failed";
}

/**
 * The shift handover page (/shift-handovers?team=<team>): the team's past handovers,
 * newest shift end first, with the server-sanitized notes, the open items and the
 * acknowledgement; and the form to write a handover. Open cases are picked by KNOTS.
 * RD-027: a page header ("My work › Shift handovers") with the team and "Write handover",
 * then windows; the kit draws the buttons and chips (no classes of src/findings).
 */
export function ShiftHandoversPage() {
  const t = useT();
  const search: HandoverSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const me = useQuery(meQueryOptions);
  const groups = useQuery(assignmentGroupsQueryOptions);
  const user = me.data?.user;
  const teams = readableTeams(user, groups.data ?? []);
  const team = search.team ?? defaultTeam(user, teams);
  const teamName = (id: string) => groups.data?.find((group) => group.id === id)?.name ?? id;
  const pickerId = useId();
  /** The team whose handover form is open; switching teams closes it. */
  const [writingFor, setWritingFor] = useState<string | null>(null);
  const noAccess =
    user !== undefined &&
    !user.roles.some((role) => TEAM_ROLES.has(role) || GLOBAL_READERS.has(role));
  const showTeam = team !== undefined && !noAccess;
  const canWrite = showTeam && mayWriteHandover(user, team);
  const writing = canWrite && writingFor === team;
  const writeButton = useFocusReturnsWhenTheFormCloses(writing);

  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.myWork") }, { label: t("shifts.page.title") }]}
        title={t("shifts.page.title")}
        description={t("shifts.page.intro")}
        actions={
          showTeam ? (
            <>
              <div className={styles.teamPicker}>
                <label className={styles.label} htmlFor={pickerId}>
                  {t("shifts.page.team")}
                </label>
                <select
                  id={pickerId}
                  className={`${bevelSunken} ${styles.input}`}
                  value={team}
                  onChange={(event) =>
                    void navigate({
                      to: shiftRoutePaths.handovers,
                      search: (previous: Record<string, unknown>) => ({
                        ...previous,
                        team: event.target.value,
                      }),
                    })
                  }
                >
                  {teams.some((group) => group.id === team) ? null : (
                    <option value={team}>{team}</option>
                  )}
                  {teams.map((group) => (
                    <option key={group.id} value={group.id}>
                      {group.name}
                    </option>
                  ))}
                </select>
              </div>
              {canWrite && !writing ? (
                <Button ref={writeButton} variant="primary" onClick={() => setWritingFor(team)}>
                  {t("shifts.write.open")}
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      />
      {me.isPending || groups.isPending ? <Loading /> : null}
      {noAccess ? (
        <p role="alert" className={styles.notice}>
          {t("shifts.page.forbidden")}
        </p>
      ) : null}
      {!noAccess && user !== undefined && groups.data !== undefined && team === undefined ? (
        <p className={styles.notice}>{t("shifts.page.noTeams")}</p>
      ) : null}
      {showTeam ? (
        <>
          {canWrite ? (
            <WriteHandover
              key={team}
              team={team}
              teamName={teamName(team)}
              open={writing}
              onClose={() => setWritingFor(null)}
            />
          ) : null}
          <Window
            id="shifts.past"
            title={t("shifts.page.list")}
            icon="history"
            note={teamName(team)}
            initiallyActive
          >
            <HandoverList team={team} user={user} />
          </Window>
        </>
      ) : null}
    </div>
  );
}

/** The form closed (published or "Close the form"): focus returns to "Write handover". */
function useFocusReturnsWhenTheFormCloses(writing: boolean) {
  const writeButton = useRef<HTMLButtonElement>(null);
  const wasWriting = useRef(false);
  useEffect(() => {
    if (wasWriting.current && !writing) writeButton.current?.focus();
    wasWriting.current = writing;
  }, [writing]);
  return writeButton;
}

function Loading() {
  const t = useT();
  return (
    <p role="status" className={styles.muted}>
      {t("common.loading")}
    </p>
  );
}

function HandoverList({ team, user }: { team: string; user: SessionUser | undefined }) {
  const t = useT();
  const list = useInfiniteQuery(handoversQueryOptions(team));
  if (list.isPending) return <Loading />;
  if (list.isError) {
    if (errorStatus(list.error) === 403) {
      return (
        <p role="alert" className={styles.notice}>
          {t("shifts.page.forbidden")}
        </p>
      );
    }
    return (
      <div role="alert" className={styles.alert}>
        <p>{t("shifts.page.loadError")}</p>
        <Button onClick={() => void list.refetch()}>{t("common.retry")}</Button>
      </div>
    );
  }
  const items = list.data.pages.flatMap((page) => page.items);
  if (items.length === 0) return <p className={styles.muted}>{t("shifts.page.empty")}</p>;
  return (
    <>
      <ul className={styles.cards}>
        {items.map((handover) => (
          <li key={handover.id}>
            <HandoverCard handover={handover} user={user} />
          </li>
        ))}
      </ul>
      {list.hasNextPage ? (
        <div>
          <Button disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
            {list.isFetchingNextPage ? t("shifts.page.loadingOlder") : t("shifts.page.older")}
          </Button>
        </div>
      ) : null}
    </>
  );
}

function HandoverCard({
  handover,
  user,
}: {
  handover: ShiftHandover;
  user: SessionUser | undefined;
}) {
  const t = useT();
  const locale = useLocale();
  const titleId = useId();
  const acknowledge = useAcknowledgeHandover();
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const items = handover.openItems ?? [];
  const own = user !== undefined && handover.author === user.id;
  const acknowledged = (handover.acknowledgedBy ?? null) !== null;

  const onAcknowledge = async () => {
    setMessage(null);
    try {
      await acknowledge.mutateAsync(handover.id);
      setMessage({ ok: true, text: t("shifts.card.acknowledgedNow") });
    } catch (error: unknown) {
      setMessage({ ok: false, text: t(handoverErrorKey(error)) });
    }
  };

  return (
    <article className={`${bevelRaised} ${styles.card}`} aria-labelledby={titleId}>
      <div className={styles.cardHeader}>
        <h3 id={titleId} className={styles.cardTitle}>
          {t("shifts.card.shift", {
            start: formatDateTime(handover.shiftStart, locale),
            end: formatDateTime(handover.shiftEnd, locale),
          })}
        </h3>
        {acknowledged ? null : <Chip tone="warning">{t("shifts.card.notAcknowledged")}</Chip>}
      </div>
      <dl className={styles.facts}>
        <dt>{t("shifts.card.author")}</dt>
        <dd>
          <UserRef userId={handover.author} />
        </dd>
        <dt>{t("shifts.card.createdAt")}</dt>
        <dd>
          <DateTime iso={handover.createdAt} />
        </dd>
        {acknowledged && handover.acknowledgedBy != null ? (
          <>
            <dt>{t("shifts.card.acknowledged")}</dt>
            <dd>
              <UserRef userId={handover.acknowledgedBy} />{" "}
              {handover.acknowledgedAt != null ? (
                <span className={styles.muted}>
                  {t("shifts.card.acknowledgedAt")} <DateTime iso={handover.acknowledgedAt} />
                </span>
              ) : null}
            </dd>
          </>
        ) : null}
      </dl>
      <div className={styles.section}>
        <h4 className={styles.subTitle}>{t("shifts.card.notes")}</h4>
        {handover.notesMd.trim() === "" ? (
          <p className={styles.muted}>{t("shifts.card.noNotes")}</p>
        ) : (
          <MarkdownHtml html={handover.html} fallbackText={handover.notesMd} />
        )}
      </div>
      <OpenItems items={items} />
      {message !== null ? (
        <p
          role={message.ok ? "status" : "alert"}
          className={message.ok ? styles.success : styles.fieldError}
        >
          {message.text}
        </p>
      ) : null}
      {own && !acknowledged ? <p className={styles.muted}>{t("shifts.card.ownHandover")}</p> : null}
      {mayAcknowledge(user, handover) ? (
        <div>
          <Button
            variant="primary"
            disabled={acknowledge.isPending}
            onClick={() => void onAcknowledge()}
          >
            {acknowledge.isPending ? t("shifts.card.acknowledging") : t("shifts.card.acknowledge")}
          </Button>
        </div>
      ) : null}
    </article>
  );
}

function OpenItems({ items }: { items: readonly HandoverItem[] }) {
  const t = useT();
  if (items.length === 0) return <p className={styles.muted}>{t("shifts.items.none")}</p>;
  return (
    <div className={styles.itemGroups}>
      {ITEM_KINDS.map((kind) => {
        const ofKind = items.filter((item) => item.kind === kind);
        if (ofKind.length === 0) return null;
        return (
          <div key={kind} className={styles.section}>
            <h4 className={styles.subTitle}>{t(`shifts.items.${kind}`)}</h4>
            {kind === "open_case" ? (
              <p className={styles.hint}>{t("shifts.items.autoHint")}</p>
            ) : null}
            <ItemList items={ofKind} />
          </div>
        );
      })}
    </div>
  );
}

function ItemList({ items, label }: { items: readonly HandoverItem[]; label?: string }) {
  return (
    <ul className={styles.list} aria-label={label}>
      {items.map((item, index) => (
        <li key={`${item.ticketId}-${String(index)}`}>
          <TicketRef ticketId={item.ticketId} />
          {item.note !== undefined && item.note !== "" ? (
            <>
              {" "}
              <span className={styles.text}>{item.note}</span>
            </>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

interface ItemDraft {
  key: number;
  ticketId: string;
  kind: ManualKind;
  note: string;
}

/**
 * Focus moves into the form when it opens, which makes its window the active one; the
 * window also takes the green bar when no window is active yet (`initiallyActive`).
 */
function WriteHandover({
  team,
  teamName,
  open,
  onClose,
}: {
  team: string;
  teamName: string;
  /** The form is open; after publishing it closes and the window keeps the result. */
  open: boolean;
  onClose: () => void;
}) {
  const t = useT();
  const baseId = useId();
  const create = useCreateHandover();
  const startRef = useRef<HTMLInputElement>(null);
  const [start, setStart] = useState(() => toLocalInputValue(Date.now() - 8 * HOUR));
  const [end, setEnd] = useState(() => toLocalInputValue(Date.now()));
  const [notes, setNotes] = useState("");
  const [items, setItems] = useState<ItemDraft[]>([]);
  const [nextKey, setNextKey] = useState(0);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<string | null>(null);
  const [published, setPublished] = useState<ShiftHandover | null>(null);
  const errorId = (name: string) => `${baseId}-${name}-error`;
  const autoPicked = (published?.openItems ?? []).filter((item) => item.kind === "open_case");

  /**
   * Opening the form again starts a new handover: the last result goes, the shift is first.
   * State is adjusted while rendering, as React recommends over an effect.
   */
  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) setPublished(null);
  }
  useEffect(() => {
    if (open) startRef.current?.focus();
  }, [open]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const found: Record<string, string> = {};
    const shiftStart = fromLocalInputValue(start);
    const shiftEnd = fromLocalInputValue(end);
    const now = Date.now();
    if (
      shiftStart === undefined ||
      shiftEnd === undefined ||
      Date.parse(shiftStart) > now ||
      Date.parse(shiftEnd) <= Date.parse(shiftStart) ||
      Date.parse(shiftEnd) - Date.parse(shiftStart) > 24 * HOUR
    ) {
      found.shift = t("shifts.invalid.shift");
    }
    if (notes.trim() === "" || notes.length > NOTES_MAX_LENGTH) {
      found.notes = t("shifts.invalid.notes");
    }
    const openItems = items.map((item) => ({
      ticketId: item.ticketId.trim().toUpperCase(),
      kind: item.kind,
      note: item.note.trim(),
    }));
    if (openItems.some((item) => !TICKET_ID_RE.test(item.ticketId) || item.note.length > 500)) {
      found.items = t("shifts.invalid.items");
    }
    setErrors(found);
    if (Object.keys(found).length > 0 || shiftStart === undefined || shiftEnd === undefined) {
      return;
    }
    const body = { team, shiftStart, shiftEnd, notesMd: notes, openItems };
    if (!schemas.CreateShiftHandoverBody.safeParse(body).success) {
      setFailure(t("shifts.error.invalid"));
      return;
    }
    try {
      const created = await create.mutateAsync(body);
      setPublished(created);
      setNotes("");
      setItems([]);
      onClose();
    } catch (error: unknown) {
      setFailure(t(handoverErrorKey(error)));
    }
  };

  if (!open && published === null) return null;
  return (
    <Window
      id="shifts.write"
      title={t("shifts.write.title")}
      icon="handover"
      note={teamName}
      initiallyActive
    >
      {published !== null ? (
        <div role="status" className={styles.success}>
          <p>{t("shifts.write.published", { count: autoPicked.length })}</p>
          {autoPicked.length > 0 ? (
            <ItemList items={autoPicked} label={t("shifts.write.publishedItems")} />
          ) : null}
        </div>
      ) : null}
      {open ? (
        <form className={styles.form} onSubmit={(event) => void submit(event)} noValidate>
          <p className={styles.notice}>{t("shifts.write.autoPicked")}</p>
          <fieldset
            className={styles.fieldset}
            aria-describedby={[
              `${baseId}-shift-hint`,
              errors.shift === undefined ? null : errorId("shift"),
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <legend className={styles.label}>{t("shifts.write.shift")}</legend>
            <div className={styles.grid}>
              <div>
                <label className={styles.label} htmlFor={`${baseId}-start`}>
                  {t("shifts.write.start")}
                </label>
                <input
                  ref={startRef}
                  id={`${baseId}-start`}
                  type="datetime-local"
                  className={`${bevelSunken} ${styles.input}`}
                  value={start}
                  aria-invalid={errors.shift !== undefined || undefined}
                  onChange={(event) => setStart(event.target.value)}
                />
              </div>
              <div>
                <label className={styles.label} htmlFor={`${baseId}-end`}>
                  {t("shifts.write.end")}
                </label>
                <input
                  id={`${baseId}-end`}
                  type="datetime-local"
                  className={`${bevelSunken} ${styles.input}`}
                  value={end}
                  aria-invalid={errors.shift !== undefined || undefined}
                  onChange={(event) => setEnd(event.target.value)}
                />
              </div>
            </div>
            <p id={`${baseId}-shift-hint`} className={styles.hint}>
              {t("shifts.write.shiftHint")}
            </p>
            {errors.shift !== undefined ? (
              <p id={errorId("shift")} className={styles.fieldError}>
                {errors.shift}
              </p>
            ) : null}
          </fieldset>
          <NotesEditor
            label={t("shifts.write.notes")}
            value={notes}
            onChange={setNotes}
            errorId={errors.notes === undefined ? undefined : errorId("notes")}
          />
          {errors.notes !== undefined ? (
            <p id={errorId("notes")} className={styles.fieldError}>
              {errors.notes}
            </p>
          ) : null}
          <fieldset
            className={styles.fieldset}
            {...(errors.items === undefined ? {} : { "aria-describedby": errorId("items") })}
          >
            <legend className={styles.label}>{t("shifts.write.items")}</legend>
            {items.map((item, index) => (
              <ItemRow
                key={item.key}
                index={index}
                item={item}
                onChange={(next) =>
                  setItems((rows) => rows.map((row) => (row.key === item.key ? next : row)))
                }
                onRemove={() => setItems((rows) => rows.filter((row) => row.key !== item.key))}
              />
            ))}
            <div>
              <Button
                disabled={items.length >= 200}
                onClick={() => {
                  setItems((rows) => [
                    ...rows,
                    { key: nextKey, ticketId: "", kind: "watch_item", note: "" },
                  ]);
                  setNextKey((key) => key + 1);
                }}
              >
                {t("shifts.write.addItem")}
              </Button>
            </div>
            {errors.items !== undefined ? (
              <p id={errorId("items")} className={styles.fieldError}>
                {errors.items}
              </p>
            ) : null}
          </fieldset>
          {failure !== null ? (
            <p role="alert" className={styles.fieldError}>
              {failure}
            </p>
          ) : null}
          <div className={styles.actions}>
            <Button type="submit" variant="primary" disabled={create.isPending}>
              {create.isPending ? t("findings.shared.saving") : t("shifts.write.publish")}
            </Button>
            <Button onClick={onClose}>{t("shifts.write.cancel")}</Button>
          </div>
        </form>
      ) : null}
    </Window>
  );
}

function ItemRow({
  index,
  item,
  onChange,
  onRemove,
}: {
  index: number;
  item: ItemDraft;
  onChange: (item: ItemDraft) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const baseId = useId();
  const name = t("shifts.write.itemRow", { number: index + 1 });
  return (
    <div className={`${styles.row} ${styles.grid}`} role="group" aria-label={name}>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-ticket`}>
          {t("shifts.write.itemTicket")}
        </label>
        <input
          id={`${baseId}-ticket`}
          className={`${bevelSunken} ${styles.input}`}
          value={item.ticketId}
          autoComplete="off"
          onChange={(event) => onChange({ ...item, ticketId: event.target.value })}
        />
      </div>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-kind`}>
          {t("shifts.write.itemKind")}
        </label>
        <select
          id={`${baseId}-kind`}
          className={`${bevelSunken} ${styles.input}`}
          value={item.kind}
          onChange={(event) => {
            const kind = MANUAL_KINDS.find((value) => value === event.target.value);
            if (kind !== undefined) onChange({ ...item, kind });
          }}
        >
          {MANUAL_KINDS.map((kind) => (
            <option key={kind} value={kind}>
              {t(`shifts.kind.${kind}`)}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label className={styles.label} htmlFor={`${baseId}-note`}>
          {t("shifts.write.itemNote")}
        </label>
        <input
          id={`${baseId}-note`}
          className={`${bevelSunken} ${styles.input}`}
          value={item.note}
          maxLength={500}
          onChange={(event) => onChange({ ...item, note: event.target.value })}
        />
      </div>
      <div className={styles.rowActions}>
        <Button onClick={onRemove} aria-label={`${t("findings.shared.remove")} ${name}`}>
          {t("findings.shared.remove")}
        </Button>
      </div>
    </div>
  );
}
