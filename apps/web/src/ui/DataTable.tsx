import { useId, type ReactNode, type TableHTMLAttributes } from "react";

import { visuallyHidden } from "../styles/classes";
import styles from "./DataTable.module.css";

/** Extra attributes of the `<table>`: ARIA (`aria-describedby`, `aria-busy`) and `data-*`. */
export type DataTableTableProps = Omit<
  TableHTMLAttributes<HTMLTableElement>,
  "children" | "dangerouslySetInnerHTML"
> & {
  [data: `data-${string}`]: string | number | boolean | undefined;
};

export interface DataTableProps {
  /** The table's caption and the scroll region's name, already translated. */
  label: string;
  /** Show the caption above the table (hidden for screen readers only by default). */
  showCaption?: boolean;
  /** Tighter rows, for dense lists inside small windows. */
  density?: "normal" | "tight";
  /** Below 40 rem, one card per row with each cell's `data-label` (no header row). */
  stack?: boolean;
  /**
   * Attributes for the `<table>`, applied after the kit's own (`data-density`), so they win.
   * A `className` is added to the kit's class, never replaces it.
   */
  tableProps?: DataTableTableProps;
  children: ReactNode;
}

/**
 * The Workstation table: raised header cells, ruled rows of about 32 px, and a box that
 * scrolls sideways instead of cutting the last column off. The box is a named region a
 * keyboard can reach (tabindex 0), so a wide table can be scrolled without a mouse.
 *
 * The caller writes the <thead> and <tbody>. Cell conventions:
 * - `<th scope="col">` for column heads;
 * - `data-align="end"` on a th or td for numbers (right-aligned, mono, tabular);
 * - `data-selected="true"` on a tr for the row the list remembers (green edge);
 * - `data-label="Severity"` on a td: with `stack`, narrow screens show one card per row
 *   with that label above the value.
 */
export function DataTable({
  label,
  showCaption = false,
  density = "normal",
  stack = false,
  tableProps,
  children,
}: DataTableProps) {
  const captionId = useId();
  const tableClass =
    tableProps?.className === undefined ? styles.table : `${styles.table} ${tableProps.className}`;
  return (
    <div
      className={styles.scroll}
      role="region"
      aria-labelledby={captionId}
      tabIndex={0}
      data-stack={stack || undefined}
    >
      <table data-density={density} {...tableProps} className={tableClass}>
        <caption id={captionId} className={showCaption ? styles.caption : visuallyHidden}>
          {label}
        </caption>
        {children}
      </table>
    </div>
  );
}
