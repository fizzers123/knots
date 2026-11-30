import { useQuery } from "@tanstack/react-query";

import { useT } from "../i18n";
import { Disclosure } from "../queues/Disclosure";
import { visuallyHidden } from "../styles/classes";
import { addableTags, MAX_TAGS_PER_TICKET, mayReadTags } from "./model";
import { tagErrorKey, tagsQueryOptions, useAddTicketTag, useRemoveTicketTag } from "./api";
import { tagName, TagList } from "./TagChip";
import styles from "./Tags.module.css";

export interface TicketTagsProps {
  ticketId: string;
  tagIds: readonly string[] | undefined;
  /** The caller's roles (`GET /me`); unknown means no catalog request and no controls. */
  roles: readonly string[] | undefined;
  /** The caller may update the work item (`mayWorkTicket`). */
  canEdit: boolean;
}

/**
 * The tags of one work item in its header: chips (system tags with a lock, never
 * removable), a remove button on team tags and "Add tag" with a picker from the catalog
 * for people who may update the item (`ticket.update`, the same rule as the workflow
 * controls). There is no free text: the picker offers active team tags only (NFR-07).
 */
export function TicketTags({ ticketId, tagIds, roles, canEdit }: TicketTagsProps) {
  const t = useT();
  const readable = mayReadTags(roles);
  const catalog = useQuery({ ...tagsQueryOptions, enabled: readable });
  const add = useAddTicketTag(ticketId);
  const remove = useRemoveTicketTag(ticketId);
  const current = tagIds ?? [];
  const editable = canEdit && readable;
  const offered = addableTags(catalog.data, current);
  const full = current.length >= MAX_TAGS_PER_TICKET;
  const failed = add.isError ? add.error : remove.isError ? remove.error : null;

  if (current.length === 0 && !editable) return null;
  return (
    <div className={styles.tagRow}>
      <span className={styles.tagRowLabel}>{t("tags.header.label")}</span>
      {current.length === 0 ? <span className={styles.muted}>{t("tags.header.none")}</span> : null}
      <TagList
        tagIds={current}
        catalog={catalog.data}
        label={t("tags.header.listLabel", { id: ticketId })}
        onRemove={
          editable
            ? (tagId) => {
                add.reset();
                remove.mutate(tagId);
              }
            : undefined
        }
        removingId={remove.isPending ? remove.variables : undefined}
      />
      {editable ? (
        <Disclosure label={t("tags.picker.add")}>
          {catalog.isPending ? <p className={styles.muted}>{t("tags.loading")}</p> : null}
          {catalog.isError ? <p className={styles.errorText}>{t("tags.picker.failed")}</p> : null}
          {full ? <p className={styles.muted}>{t("tags.picker.full")}</p> : null}
          {catalog.isSuccess && !full && offered.length === 0 ? (
            <p className={styles.muted}>{t("tags.picker.empty")}</p>
          ) : null}
          {catalog.isSuccess && !full && offered.length > 0 ? (
            <ul className={styles.pickerList}>
              {offered.map((tag) => (
                <li key={tag.id}>
                  <button
                    type="button"
                    className={styles.pickerItem}
                    data-closes-menu=""
                    disabled={add.isPending}
                    onClick={() => {
                      remove.reset();
                      add.mutate(tag.id);
                    }}
                  >
                    <span>
                      <span className={visuallyHidden}>{t("tags.picker.addPrefix")} </span>
                      {tagName(t, { id: tag.id, label: tag.label, system: false })}
                    </span>
                    {tag.description === "" ? null : (
                      <span className={styles.pickerDescription}>{tag.description}</span>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          ) : null}
        </Disclosure>
      ) : null}
      <span role="status" className={failed === null ? styles.caption : styles.errorText}>
        {failed === null ? "" : t(tagErrorKey(failed))}
      </span>
    </div>
  );
}
