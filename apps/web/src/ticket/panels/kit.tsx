import { useId, type ReactNode } from "react";

import { useT } from "../../i18n";
import styles from "../TicketPage.module.css";

/**
 * Building blocks for the context panels: fact lists, tables in a keyboard-scrollable
 * region (narrow screens), sub-headings and empty states.
 */
export interface Fact {
  /** Catalog key of the term. */
  term: string;
  value: ReactNode;
}

/** A definition list; facts with an empty value are left out. */
export function Facts({ facts }: { facts: readonly Fact[] }) {
  const t = useT();
  const shown = facts.filter((f) => f.value !== undefined && f.value !== null && f.value !== "");
  if (shown.length === 0) return null;
  return (
    <dl className={styles.facts}>
      {shown.map((fact) => (
        <div key={fact.term} className={styles.fact}>
          <dt>{t(fact.term)}</dt>
          <dd>{fact.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export interface Column<R> {
  /** Catalog key of the header. */
  header: string;
  cell: (row: R) => ReactNode;
}

/** A table that scrolls sideways on narrow screens; the region is focusable for keyboard scrolling. */
export function DataTable<R>({
  caption,
  columns,
  rows,
  rowKey,
}: {
  /** Catalog key of the caption. */
  caption: string;
  columns: readonly Column<R>[];
  rows: readonly R[];
  rowKey: (row: R, index: number) => string;
}) {
  const t = useT();
  const id = useId();
  if (rows.length === 0) return null;
  return (
    <div className={styles.tableScroll} role="region" aria-labelledby={id} tabIndex={0}>
      <table className={styles.table}>
        <caption id={id} className={styles.caption}>
          {t(caption)}
        </caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.header} scope="col">
                {t(column.header)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={rowKey(row, index)}>
              {columns.map((column) => (
                <td key={column.header}>{column.cell(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SubHeading({ children }: { children: ReactNode }) {
  return <h4 className={styles.subHeading}>{children}</h4>;
}

export function Card({
  title,
  children,
  level = 3,
}: {
  title: ReactNode;
  children: ReactNode;
  level?: 3 | 4;
}) {
  const Heading = level === 3 ? "h3" : "h4";
  return (
    <section className={styles.card}>
      <Heading className={styles.cardTitle}>{title}</Heading>
      {children}
    </section>
  );
}

export function Empty({ text }: { text: string }) {
  return <p className={styles.muted}>{text}</p>;
}

/** `notFound` lists from the enrichment: subjects the product did not know. */
export function NotFound({
  ids,
  render,
}: {
  ids: readonly string[];
  render?: (id: string) => ReactNode;
}) {
  const t = useT();
  if (ids.length === 0) return null;
  return (
    <p className={styles.muted}>
      {t("ticket.section.notFound")}{" "}
      {ids.map((id, index) => (
        <span key={id}>
          {index > 0 ? ", " : null}
          {render === undefined ? id : render(id)}
        </span>
      ))}
    </p>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <code className={styles.mono}>{children}</code>;
}

export function Chips({ items }: { items: readonly string[] }) {
  if (items.length === 0) return null;
  return (
    <ul className={styles.chips}>
      {items.map((item) => (
        <li key={item} className={styles.chip}>
          {item}
        </li>
      ))}
    </ul>
  );
}

export function PlainList({ children }: { children: ReactNode }) {
  return <ul className={styles.plainList}>{children}</ul>;
}
