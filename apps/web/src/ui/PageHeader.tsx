import type { ReactNode, Ref } from "react";

import { useT } from "../i18n";
import type { BrowsePosition } from "../shell/browse";
import { bevelButton, mono } from "../styles/classes";
import { InAppLink } from "./InAppLink";
import styles from "./PageHeader.module.css";

export interface Crumb {
  /** Already translated. */
  label: string;
  /** An in-app path. Omit for a heading without a page of its own ("Detection and response"). */
  href?: string;
  /** Show the label in the mono face (an id such as `SEC-INC-48213`). */
  mono?: boolean;
}

/**
 * The trail to the current page. The last item is the current page: it is never a link
 * and carries `aria-current="page"`.
 */
export function Breadcrumbs({ items }: { items: readonly Crumb[] }) {
  const t = useT();
  if (items.length === 0) return null;
  const last = items.length - 1;
  return (
    <nav className={styles.crumbs} aria-label={t("ui.breadcrumbs.label")}>
      <ol>
        {items.map((item, index) => {
          const className = item.mono === true ? mono : undefined;
          return (
            <li key={`${String(index)}-${item.label}`}>
              {index === last ? (
                <span className={className} aria-current="page">
                  {item.label}
                </span>
              ) : item.href === undefined ? (
                <span className={className}>{item.label}</span>
              ) : (
                <InAppLink href={item.href} className={className}>
                  {item.label}
                </InAppLink>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

export interface BrowseProps {
  /** `browsePosition(itemId)` from shell/browse.ts; nothing is shown when undefined. */
  position: BrowsePosition | undefined;
  /** The page of an item in the list, for example `(id) => \`/tickets/${id}\``. */
  hrefFor: (id: string) => string;
  /** Show "← {list}" back to the list (default true). */
  back?: boolean;
  /** The keys that also step, announced with aria-keyshortcuts (the ticket page's `[` `]`). */
  keyShortcuts?: { previous: string; next: string };
}

/** "← SOC L2 · 3 of 7 · ‹ Previous · Next ›", for a page opened from a list. */
export function Browse({ position, hrefFor, back = true, keyShortcuts }: BrowseProps) {
  const t = useT();
  if (position === undefined) return null;

  const step = (id: string | undefined, which: "previous" | "next") => {
    const label = t(which === "previous" ? "ui.browse.previous" : "ui.browse.next");
    const glyph = which === "previous" ? "‹" : "›";
    const content =
      which === "previous" ? (
        <>
          <span aria-hidden="true">{glyph}</span> {label}
        </>
      ) : (
        <>
          {label} <span aria-hidden="true">{glyph}</span>
        </>
      );
    if (id === undefined) {
      return (
        <span className={`${bevelButton} ${styles.step}`} aria-disabled="true">
          {content}
        </span>
      );
    }
    return (
      <InAppLink
        href={hrefFor(id)}
        className={`${bevelButton} ${styles.step}`}
        title={id}
        aria-keyshortcuts={keyShortcuts?.[which]}
      >
        {content}
      </InAppLink>
    );
  };

  return (
    <nav className={styles.browse} aria-label={t("ui.browse.label")}>
      {back ? (
        <InAppLink href={position.href} className={styles.back}>
          {t("ui.browse.back", { list: position.caption })}
        </InAppLink>
      ) : null}
      <span className={styles.position}>
        {t("ui.browse.position", { position: position.position, total: position.total })}
      </span>
      {step(position.previous, "previous")}
      {step(position.next, "next")}
    </nav>
  );
}

export interface PageHeaderProps {
  /** The page title (the page's only h1), already translated or API data. */
  title: ReactNode;
  breadcrumbs?: readonly Crumb[];
  /** Usually a <Browse>, shown at the right of the breadcrumb. */
  browse?: ReactNode;
  /** A line above the title: the item id and its chips (Chip, Classification, …). */
  chips?: ReactNode;
  /** The primary actions, at the right of the title. */
  actions?: ReactNode;
  /** One or two sentences under the title. */
  description?: ReactNode;
  /** Anything else of the header (the incident's fields and workflow buttons). */
  children?: ReactNode;
  /** The h1's id, for a section labelled by it. */
  titleId?: string;
  /**
   * A ref to the h1, for a page that moves focus to its title. When given, the h1 also gets
   * `tabIndex={-1}` so it can take focus without entering the tab order.
   */
  titleRef?: Ref<HTMLHeadingElement>;
}

/**
 * The page header (ADR 0020 U3): a breadcrumb that follows the sidebar, Previous/Next when
 * there is a list context, the title with its chips, the primary actions and a short
 * description. Every part but the title is optional.
 *
 * A div, not a <header>: inside `main` a header is no banner for browsers, but jsdom and
 * Testing Library still report one, and the app's top bar must stay the only banner.
 */
export function PageHeader({
  title,
  breadcrumbs,
  browse,
  chips,
  actions,
  description,
  children,
  titleId,
  titleRef,
}: PageHeaderProps) {
  const hasTop = (breadcrumbs !== undefined && breadcrumbs.length > 0) || browse !== undefined;
  return (
    <div className={styles.header} data-page-header="">
      {hasTop ? (
        <div className={styles.top}>
          {breadcrumbs === undefined ? <span /> : <Breadcrumbs items={breadcrumbs} />}
          {browse}
        </div>
      ) : null}
      {chips === undefined ? null : <div className={styles.chips}>{chips}</div>}
      <div className={styles.titleRow}>
        <h1
          id={titleId}
          ref={titleRef}
          tabIndex={titleRef === undefined ? undefined : -1}
          className={styles.title}
        >
          {title}
        </h1>
        {actions === undefined ? null : <div className={styles.actions}>{actions}</div>}
      </div>
      {description === undefined ? null : <div className={styles.description}>{description}</div>}
      {children}
    </div>
  );
}
