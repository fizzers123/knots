import { useId } from "react";

import { useT } from "../i18n";
import styles from "./Access.module.css";
import { ConnectControl } from "./ConnectControl";
import type { AccessTarget } from "./sessions";

export interface RailAccessProps {
  ticketId: string;
  targets: readonly AccessTarget[];
  headingLevel?: 2 | 3;
}

/** Compact Connect controls for the ticket's right rail. */
export function RailAccess({ ticketId, targets, headingLevel = 2 }: RailAccessProps) {
  const t = useT();
  const titleId = useId();
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section className={styles.rail} aria-labelledby={titleId}>
      <Heading id={titleId} className={styles.subTitle}>
        {t("access.rail.title")}
      </Heading>
      <ul className={styles.targets}>
        {targets.map((target) => (
          <li key={target.entityId}>
            <ConnectControl ticketId={ticketId} target={target} compact />
          </li>
        ))}
      </ul>
    </section>
  );
}
