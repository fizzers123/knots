import { useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";

import { DateTime } from "../findings/shared";
import { Dialog } from "../flows/Dialog";
import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { bevelSunken, mono } from "../styles/classes";
import { Button, DataTable, PageHeader, Window } from "../ui";
import { meQueryOptions } from "../ticket/queries";
import { tagErrorKey, tagsQueryOptions, useCreateTag, useUpdateTag } from "./api";
import { mayManageTags, mayReadTags, TAG_ID_RE, tagView, type Tag, type TagColor } from "./model";
import { TagChip } from "./TagChip";
import styles from "./Tags.module.css";

const COLORS: readonly TagColor[] = ["neutral", "accent", "success", "warning", "danger"];
const LABEL_MAX = 60;
const DESCRIPTION_MAX = 300;

function ColorSelect({ value, onChange }: { value: TagColor; onChange: (c: TagColor) => void }) {
  const t = useT();
  const id = useId();
  return (
    <div className={styles.field}>
      <label htmlFor={id}>{t("tags.catalog.color")}</label>
      <select
        id={id}
        className={`${bevelSunken} ${styles.input}`}
        value={value}
        onChange={(event) => {
          const next = COLORS.find((color) => color === event.currentTarget.value);
          if (next !== undefined) onChange(next);
        }}
      >
        {COLORS.map((color) => (
          <option key={color} value={color}>
            {t(`tags.color.${color}`)}
          </option>
        ))}
      </select>
    </div>
  );
}

function TextField({
  label,
  value,
  maxLength,
  onChange,
  hint,
  required = false,
}: {
  label: string;
  value: string;
  maxLength: number;
  onChange: (value: string) => void;
  hint?: string;
  required?: boolean;
}) {
  const id = useId();
  return (
    <div className={styles.field}>
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className={`${bevelSunken} ${styles.input}`}
        value={value}
        maxLength={maxLength}
        required={required}
        aria-required={required}
        aria-describedby={hint === undefined ? undefined : `${id}-hint`}
        onChange={(event) => onChange(event.currentTarget.value)}
      />
      {hint === undefined ? null : (
        <span id={`${id}-hint`} className={styles.muted}>
          {hint}
        </span>
      )}
    </div>
  );
}

function NewTagForm() {
  const t = useT();
  const create = useCreateTag();
  const [id, setId] = useState("");
  const [label, setLabel] = useState("");
  const [description, setDescription] = useState("");
  const [color, setColor] = useState<TagColor>("neutral");
  const [done, setDone] = useState("");
  const validId = TAG_ID_RE.test(id);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!validId || label.trim() === "" || create.isPending) return;
    setDone("");
    create.mutate(
      { id, label: label.trim(), description: description.trim(), color },
      {
        onSuccess: (tag) => {
          setDone(t("tags.catalog.created", { name: tag.label }));
          setId("");
          setLabel("");
          setDescription("");
          setColor("neutral");
        },
      },
    );
  };
  return (
    <Window id="tags.new" title={t("tags.catalog.new")} icon="rule" initiallyActive>
      <p className={styles.muted}>{t("tags.catalog.newIntro")}</p>
      <form className={styles.form} noValidate onSubmit={submit}>
        <TextField
          label={t("tags.catalog.id")}
          hint={t("tags.catalog.idHint")}
          value={id}
          maxLength={64}
          required
          onChange={(value) => setId(value.trim().toLowerCase())}
        />
        <TextField
          label={t("tags.catalog.label")}
          value={label}
          maxLength={LABEL_MAX}
          required
          onChange={setLabel}
        />
        <TextField
          label={t("tags.catalog.description")}
          value={description}
          maxLength={DESCRIPTION_MAX}
          onChange={setDescription}
        />
        <ColorSelect value={color} onChange={setColor} />
        <div className={styles.actions}>
          <Button
            type="submit"
            variant="primary"
            disabled={!validId || label.trim() === "" || create.isPending}
          >
            {create.isPending ? t("tags.catalog.saving") : t("tags.catalog.create")}
          </Button>
        </div>
      </form>
      <p role="status" className={styles.muted}>
        {done}
      </p>
      {create.isError ? (
        <p role="alert" className={styles.alert}>
          {t(
            tagErrorKey(create.error) === "tags.error.conflict"
              ? "tags.catalog.exists"
              : tagErrorKey(create.error),
          )}
        </p>
      ) : null}
    </Window>
  );
}

function EditDialog({ tag, onClose }: { tag: Tag; onClose: () => void }) {
  const t = useT();
  const update = useUpdateTag();
  const activeId = useId();
  const [label, setLabel] = useState(tag.label);
  const [description, setDescription] = useState(tag.description);
  const [color, setColor] = useState<TagColor>(tag.color);
  const [active, setActive] = useState(tag.active);
  const changed =
    label.trim() !== tag.label ||
    description.trim() !== tag.description ||
    color !== tag.color ||
    active !== tag.active;
  return (
    <Dialog
      title={t("tags.catalog.editTitle", { name: tag.label })}
      description={<p>{t("tags.catalog.editBody", { id: tag.id })}</p>}
      submitLabel={t("tags.catalog.save")}
      pending={update.isPending}
      canSubmit={changed && label.trim() !== ""}
      onClose={onClose}
      onSubmit={() =>
        update.mutate(
          {
            tagId: tag.id,
            body: {
              ...(label.trim() === tag.label ? {} : { label: label.trim() }),
              ...(description.trim() === tag.description
                ? {}
                : { description: description.trim() }),
              ...(color === tag.color ? {} : { color }),
              ...(active === tag.active ? {} : { active }),
            },
          },
          { onSuccess: onClose },
        )
      }
    >
      <TextField
        label={t("tags.catalog.label")}
        value={label}
        maxLength={LABEL_MAX}
        required
        onChange={setLabel}
      />
      <TextField
        label={t("tags.catalog.description")}
        value={description}
        maxLength={DESCRIPTION_MAX}
        onChange={setDescription}
      />
      <ColorSelect value={color} onChange={setColor} />
      <div className={styles.checkboxField}>
        <input
          id={activeId}
          type="checkbox"
          checked={active}
          aria-describedby={`${activeId}-hint`}
          onChange={(event) => setActive(event.currentTarget.checked)}
        />
        <label htmlFor={activeId}>{t("tags.catalog.activeLabel")}</label>
      </div>
      <p id={`${activeId}-hint`} className={styles.muted}>
        {t("tags.catalog.activeHint")}
      </p>
      {update.isError ? (
        <p role="alert" className={styles.alert}>
          {t(tagErrorKey(update.error))}
        </p>
      ) : null}
    </Dialog>
  );
}

function SystemTags({ tags }: { tags: readonly Tag[] }) {
  const t = useT();
  const column = (key: string) => t(`tags.catalog.${key}`);
  return (
    <Window
      id="tags.system"
      title={t("tags.catalog.system")}
      icon="seal"
      note={t("tags.catalog.systemNote")}
    >
      <p className={styles.muted}>{t("tags.catalog.systemIntro")}</p>
      <DataTable label={t("tags.catalog.systemTable")} stack>
        <thead>
          <tr>
            <th scope="col">{column("tag")}</th>
            <th scope="col">{column("id")}</th>
            <th scope="col">{column("description")}</th>
          </tr>
        </thead>
        <tbody>
          {tags.map((tag) => (
            <tr key={tag.id}>
              <td data-label={column("tag")}>
                <TagChip tag={tagView(tag.id, tags)} />
              </td>
              <td data-label={column("id")} className={mono}>
                {tag.id}
              </td>
              <td data-label={column("description")}>{tag.description}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </Window>
  );
}

function TeamTags({ tags, manage }: { tags: readonly Tag[]; manage: boolean }) {
  const t = useT();
  const name = useDisplayName();
  const [editing, setEditing] = useState<Tag | null>(null);
  const column = (key: string) => t(`tags.catalog.${key}`);
  return (
    <Window
      id="tags.team"
      title={t("tags.catalog.team")}
      icon="list"
      note={t("tags.catalog.teamNote")}
      initiallyActive={!manage}
    >
      <p className={styles.muted}>{t("tags.catalog.teamIntro")}</p>
      {tags.length === 0 ? (
        <p className={styles.muted}>{t("tags.catalog.empty")}</p>
      ) : (
        <DataTable label={t("tags.catalog.teamTable")} stack>
          <thead>
            <tr>
              <th scope="col">{column("tag")}</th>
              <th scope="col">{column("id")}</th>
              <th scope="col">{column("description")}</th>
              <th scope="col">{column("status")}</th>
              <th scope="col">{column("changed")}</th>
              {manage ? <th scope="col">{column("actions")}</th> : null}
            </tr>
          </thead>
          <tbody>
            {tags.map((tag) => (
              <tr key={tag.id}>
                <td data-label={column("tag")}>
                  <TagChip tag={tagView(tag.id, tags)} />
                </td>
                <td data-label={column("id")} className={mono}>
                  {tag.id}
                </td>
                <td data-label={column("description")}>{tag.description}</td>
                <td data-label={column("status")}>
                  {t(tag.active ? "tags.catalog.active" : "tags.catalog.inactive")}
                </td>
                <td data-label={column("changed")}>
                  {tag.updatedBy == null ? null : name(tag.updatedBy)}{" "}
                  <DateTime iso={tag.updatedAt ?? tag.createdAt} />
                </td>
                {manage ? (
                  <td data-label={column("actions")}>
                    <Button
                      size="small"
                      aria-label={t("tags.catalog.editFor", { name: tag.label })}
                      onClick={() => setEditing(tag)}
                    >
                      {t("tags.catalog.edit")}
                    </Button>
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </DataTable>
      )}
      {editing !== null ? <EditDialog tag={editing} onClose={() => setEditing(null)} /> : null}
    </Window>
  );
}

function Catalog({ manage }: { manage: boolean }) {
  const t = useT();
  const catalog = useQuery(tagsQueryOptions);
  if (catalog.isPending) {
    return (
      <p role="status" className={styles.muted}>
        {t("tags.loading")}
      </p>
    );
  }
  if (catalog.isError) {
    return (
      <div role="alert" className={styles.alert}>
        <p>{t(tagErrorKey(catalog.error))}</p>
        <Button onClick={() => void catalog.refetch()}>{t("common.retry")}</Button>
      </div>
    );
  }
  const system = catalog.data.filter((tag) => tag.kind === "system");
  const team = catalog.data
    .filter((tag) => tag.kind === "team")
    .sort((a, b) => Number(b.active) - Number(a.active) || a.label.localeCompare(b.label));
  return (
    <>
      {manage ? null : <p className={styles.notice}>{t("tags.catalog.readOnly")}</p>}
      {manage ? <NewTagForm /> : null}
      <TeamTags tags={team} manage={manage} />
      <SystemTags tags={system} />
    </>
  );
}

/**
 * /admin/tags: the tag catalog. SOC leads add team tags, change their label, description
 * and colour, and retire them (inactive tags stay on work items but can no longer be
 * added). System tags are listed read only: KNOTS sets them, nobody else (LIVE L12).
 * Every other business role sees the catalog read only; platform admins and employees
 * have no access (`tag.read`).
 */
export function CatalogPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.platform") }, { label: t("tags.catalog.title") }]}
        title={t("tags.catalog.title")}
        description={t("tags.catalog.intro")}
      />
      {me.isPending ? (
        <p role="status" className={styles.muted}>
          {t("tags.loading")}
        </p>
      ) : null}
      {me.isError ? (
        <p role="alert" className={styles.alert}>
          {t("tags.error.failed")}
        </p>
      ) : null}
      {me.isSuccess && !mayReadTags(roles) ? (
        <p role="alert" className={styles.notice}>
          {t("tags.catalog.forbidden")}
        </p>
      ) : null}
      {me.isSuccess && mayReadTags(roles) ? <Catalog manage={mayManageTags(roles)} /> : null}
    </div>
  );
}
