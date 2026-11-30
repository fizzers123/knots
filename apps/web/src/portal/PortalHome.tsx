import { Link } from "@tanstack/react-router";

import { useT } from "../i18n";
import { PageHeader, Window, type WindowIconKind } from "../ui";
import { PORTAL_PATHS } from "./paths";
import styles from "./Portal.module.css";
import { PHISHING_PRESET, type ReportSearch } from "./report";

interface Entry {
  id: string;
  to: string;
  search?: ReportSearch;
}

interface Group {
  id: string;
  icon: WindowIconKind;
  entries: readonly Entry[];
  /** The note under the entries ("an attack in progress: also call"). */
  footnote?: string;
}

/** In this order: the links of the page read phishing, report, access, firewall, requests. */
const GROUPS: readonly Group[] = [
  {
    id: "report",
    icon: "alert",
    entries: [
      { id: "phishing", to: PORTAL_PATHS.report, search: { category: PHISHING_PRESET } },
      { id: "report", to: PORTAL_PATHS.report },
    ],
    footnote: "portal.home.urgent",
  },
  {
    id: "request",
    icon: "key",
    entries: [
      { id: "access", to: PORTAL_PATHS.access },
      { id: "firewall", to: PORTAL_PATHS.firewall },
    ],
  },
  { id: "follow", icon: "history", entries: [{ id: "requests", to: PORTAL_PATHS.requests }] },
];

/**
 * The staff portal start page (RD-026: as windows): "Report phishing" (the most common
 * report, preset so the form starts at step 2) and the report form, the two request
 * forms, and "My requests". The sidebar's Portal › Start links here.
 */
export function PortalHome() {
  const t = useT();
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("portal.crumb") }, { label: t("portal.home.title") }]}
        title={t("portal.home.title")}
        description={t("portal.home.intro")}
      />
      <div className={styles.startGrid}>
        {GROUPS.map((group, index) => (
          <Window
            key={group.id}
            id={`portal.start-${group.id}`}
            title={t(`portal.home.window.${group.id}`)}
            icon={group.icon}
            initiallyActive={index === 0}
            className={group.id === "report" ? (styles.startWide ?? "") : ""}
          >
            <ul className={styles.entries}>
              {group.entries.map((entry) => (
                <li
                  key={entry.id}
                  className={styles.entry}
                  data-preset={entry.search === undefined ? undefined : "true"}
                >
                  <Link
                    to={entry.to}
                    {...(entry.search === undefined ? {} : { search: entry.search })}
                    className={styles.entryLink}
                    aria-describedby={`portal-home-${entry.id}`}
                  >
                    {t(`portal.home.${entry.id}`)}
                  </Link>
                  <p id={`portal-home-${entry.id}`} className={styles.hint}>
                    {t(`portal.home.${entry.id}Hint`)}
                  </p>
                </li>
              ))}
            </ul>
            {group.footnote === undefined ? null : (
              <p className={styles.footnote}>{t(group.footnote)}</p>
            )}
          </Window>
        ))}
      </div>
    </div>
  );
}
