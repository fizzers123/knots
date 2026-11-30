import type { SortOrder, TicketSort } from "@vibesoar/contracts-ts";
import { useId } from "react";

import { useT } from "../i18n";
import { OPTIONAL_COLUMNS, SORT_KEYS } from "./columns";
import { Disclosure } from "./Disclosure";
import { bevelSunken } from "../styles/classes";
import styles from "./QueuePage.module.css";
import { DENSITIES, type ViewPrefs } from "./viewPrefs";

export interface ViewMenuProps {
  prefs: ViewPrefs;
  onPrefs: (change: (current: ViewPrefs) => ViewPrefs) => void;
  sort: TicketSort;
  order: SortOrder;
  onSort: (sort: TicketSort, order: SortOrder) => void;
}

/**
 * The "View" menu: optional columns and density (per viewer, viewPrefs.ts) and the sort (in
 * the URL). The sort select also serves narrow screens, where the column headers with their
 * sort buttons are hidden.
 */
export function ViewMenu({ prefs, onPrefs, sort, order, onSort }: ViewMenuProps) {
  const t = useT();
  const id = useId();
  return (
    <Disclosure label={t("queues.view.label")} align="end">
      <div className={styles.viewGrid}>
        <span className={styles.selectField}>
          <label htmlFor={`${id}-sort`}>{t("queues.view.sortBy")}</label>
          <select
            id={`${id}-sort`}
            className={`${bevelSunken} ${styles.select}`}
            value={sort}
            onChange={(event) => {
              const next = SORT_KEYS.find((key) => key === event.currentTarget.value);
              if (next !== undefined) onSort(next, order);
            }}
          >
            {SORT_KEYS.map((key) => (
              <option key={key} value={key}>
                {t(`queues.sort.${key}`)}
              </option>
            ))}
          </select>
        </span>
        <span className={styles.selectField}>
          <label htmlFor={`${id}-order`}>{t("queues.view.order")}</label>
          <select
            id={`${id}-order`}
            className={`${bevelSunken} ${styles.select}`}
            value={order}
            onChange={(event) => onSort(sort, event.currentTarget.value === "asc" ? "asc" : "desc")}
          >
            <option value="asc">{t("queues.order.asc")}</option>
            <option value="desc">{t("queues.order.desc")}</option>
          </select>
        </span>

        <fieldset className={styles.viewFieldset}>
          <legend>{t("queues.view.columns")}</legend>
          {OPTIONAL_COLUMNS.map((column) => (
            <div key={column} className={styles.check}>
              <input
                id={`${id}-column-${column}`}
                type="checkbox"
                checked={prefs.columns.includes(column)}
                onChange={(event) => {
                  const checked = event.currentTarget.checked;
                  onPrefs((current) => ({
                    ...current,
                    columns: checked
                      ? OPTIONAL_COLUMNS.filter((c) => c === column || current.columns.includes(c))
                      : current.columns.filter((c) => c !== column),
                  }));
                }}
              />
              <label htmlFor={`${id}-column-${column}`}>{t(`queues.column.${column}`)}</label>
            </div>
          ))}
        </fieldset>

        <fieldset className={styles.viewFieldset}>
          <legend>{t("queues.view.density")}</legend>
          {DENSITIES.map((density) => (
            <div key={density} className={styles.check}>
              <input
                id={`${id}-density-${density}`}
                type="radio"
                name={`${id}-density`}
                checked={prefs.density === density}
                onChange={() => onPrefs((current) => ({ ...current, density }))}
              />
              <label htmlFor={`${id}-density-${density}`}>
                {t(`queues.view.density.${density}`)}
              </label>
            </div>
          ))}
        </fieldset>
      </div>
    </Disclosure>
  );
}
