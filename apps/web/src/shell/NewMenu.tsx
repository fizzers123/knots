import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId } from "react";

import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { Button } from "../ui";
import { useDisclosure } from "./disclosure";
import { newMenuOf } from "./navigation";
import styles from "./TopBar.module.css";

/**
 * New ▾ (RD-003, ADR 0020 U3): "Create" left the sidebar for this button. It offers
 * exactly `creatableTypes(roles)` (through `buildMenu`'s create section) and the chooser
 * "All work item types…" (`/create`). Roles that create nothing by hand get no button.
 */
export function NewMenu() {
  const t = useT();
  const id = useId();
  const me = useQuery(meQueryOptions);
  const { open, toggle, close, rootRef, buttonRef, onKeyDown } = useDisclosure();
  const user = me.data?.user;
  const entries = user === undefined ? [] : newMenuOf(user);
  if (entries.length === 0) return null;
  const panelId = `${id}-panel`;
  const types = entries.filter((entry) => entry.id !== "create-chooser");
  const chooser = entries.find((entry) => entry.id === "create-chooser");
  return (
    <div ref={rootRef} className={styles.popover} onKeyDown={onKeyDown}>
      <Button
        ref={buttonRef}
        className={styles.newButton}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={toggle}
      >
        <svg className={styles.plus} viewBox="0 0 12 12" aria-hidden="true" focusable="false">
          <path d="M6 1.5v9M1.5 6h9" stroke="currentColor" strokeWidth="2" />
        </svg>
        <span className={styles.newLabel}>{t("shell.new.button")}</span>
        <svg className={styles.caret} viewBox="0 0 10 6" aria-hidden="true" focusable="false">
          <path d="M0 0h10L5 6z" fill="currentColor" />
        </svg>
      </Button>
      <div id={panelId} className={styles.panel} hidden={!open}>
        {open && (
          <>
            <ul className={styles.panelList} aria-label={t("shell.new.button")}>
              {types.map((entry) => (
                <li key={entry.id}>
                  <Link
                    to={entry.to}
                    {...(entry.params === undefined ? {} : { params: entry.params })}
                    className={styles.panelLink}
                    onClick={() => close(false)}
                  >
                    {t(entry.labelKey)}
                  </Link>
                </li>
              ))}
            </ul>
            {chooser !== undefined && (
              <>
                <hr className={styles.separator} />
                <Link to={chooser.to} className={styles.panelLink} onClick={() => close(false)}>
                  {t(chooser.labelKey)}
                </Link>
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}
