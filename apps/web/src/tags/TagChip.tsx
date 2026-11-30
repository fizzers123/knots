import { useT, type Translate } from "../i18n";
import { orderTags, TESTING_TAG, type Tag, type TagView } from "./model";
import styles from "./Tags.module.css";

/** The visible name of a tag: catalog label, the built-in name of a system tag, else the ID. */
export function tagName(t: Translate, tag: Pick<TagView, "id" | "label" | "system">): string {
  if (tag.label !== undefined) return tag.label;
  if (tag.system) return t(`tags.system.${tag.id}`);
  return tag.id;
}

function LockIcon() {
  return (
    <svg className={styles.lock} viewBox="0 0 16 16" aria-hidden="true" focusable="false">
      <path
        fill="currentColor"
        d="M5 7V5a3 3 0 0 1 6 0v2h.5A1.5 1.5 0 0 1 13 8.5v5a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 3 13.5v-5A1.5 1.5 0 0 1 4.5 7H5Zm1.5 0h3V5a1.5 1.5 0 0 0-3 0v2Z"
      />
    </svg>
  );
}

export interface TagChipProps {
  tag: TagView;
  /** Offers "Remove tag <name>" (team tags only; never shown for a system tag). */
  onRemove?: (() => void) | undefined;
  removing?: boolean;
}

/**
 * Tag chips. A system tag (`testing`, `migrated-history`) shows a lock and never a
 * remove button: KNOTS sets it, nobody else (LIVE L12). A team tag may carry a remove
 * button for people who may update the work item. Tag text is catalog data, shown as text.
 */
export function TagChip({ tag, onRemove, removing = false }: TagChipProps) {
  const t = useT();
  const name = tagName(t, tag);
  const classes = [
    styles.chip,
    styles[`color-${tag.color}`] ?? "",
    tag.id === TESTING_TAG ? styles.testing : "",
    tag.active ? "" : styles.inactive,
  ].join(" ");
  const hint = tag.system
    ? t("tags.chip.systemHint")
    : tag.active
      ? tag.description
      : t("tags.chip.inactiveHint");
  return (
    <span className={classes} title={hint === "" ? undefined : hint} data-tag={tag.id}>
      {tag.system ? <LockIcon /> : null}
      <span>{name}</span>
      {tag.system ? <span className={styles.caption}>{t("tags.chip.system")}</span> : null}
      {!tag.system && onRemove !== undefined ? (
        <button
          type="button"
          className={styles.remove}
          aria-label={t("tags.chip.remove", { name })}
          disabled={removing}
          onClick={onRemove}
        >
          <span aria-hidden="true">{t("tags.chip.removeIcon")}</span>
        </button>
      ) : null}
    </span>
  );
}

export interface TagListProps {
  tagIds: readonly string[] | undefined;
  catalog: readonly Tag[] | undefined;
  /** Accessible name of the list, e.g. "Tags of SEC-INC-48213". */
  label: string;
  onRemove?: ((tagId: string) => void) | undefined;
  removingId?: string | undefined;
}

/** The tags of one work item as a list of chips, system tags first; nothing when empty. */
export function TagList({ tagIds, catalog, label, onRemove, removingId }: TagListProps) {
  const tags = orderTags(tagIds ?? [], catalog);
  if (tags.length === 0) return null;
  return (
    <ul className={styles.tagList} aria-label={label}>
      {tags.map((tag) => (
        <li key={tag.id}>
          <TagChip
            tag={tag}
            onRemove={onRemove === undefined ? undefined : () => onRemove(tag.id)}
            removing={removingId === tag.id}
          />
        </li>
      ))}
    </ul>
  );
}
