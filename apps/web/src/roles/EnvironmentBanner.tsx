import { useQuery } from "@tanstack/react-query";

import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import styles from "./Roles.module.css";

export type EnvironmentName = "demo" | "test" | "none";

/** The configured environment; anything unknown counts as the default, demo. */
export function environmentName(raw: string | undefined): EnvironmentName {
  const value = raw?.trim().toLowerCase();
  return value === "test" || value === "none" ? value : "demo";
}

export interface EnvironmentBannerProps {
  /** For tests; the build's `VITE_KNOTS_ENVIRONMENT` otherwise. */
  environment?: EnvironmentName;
}

/**
 * The environment banner of the top bar (LV-041, replaces the homelab's nginx "DEMO"
 * badge). The environment comes from the build's configuration
 * (`VITE_KNOTS_ENVIRONMENT`: demo by default, test, or none); "Demo: no MFA" comes from
 * `GET /me` `demoPasswordOnly` (LV-040): set for every session while the stack accepts
 * password-only sign-ins and step-ups (VIBESOAR_AUTH_DEMO_PASSWORD_ONLY).
 */
export function EnvironmentBanner({
  environment = environmentName(import.meta.env.VITE_KNOTS_ENVIRONMENT),
}: EnvironmentBannerProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const noMfa = me.data?.demoPasswordOnly === true;
  if (environment === "none" && !noMfa) return null;
  return (
    <div className={styles.banner} role="note" aria-label={t("roles.banner.label")}>
      {environment === "none" ? null : (
        <span
          className={environment === "demo" ? styles.bannerDemo : styles.bannerTest}
          title={t(`roles.banner.${environment}Title`)}
        >
          {t(`roles.banner.${environment}`)}
        </span>
      )}
      {noMfa ? (
        <span className={styles.bannerNoMfa} title={t("roles.banner.noMfaTitle")}>
          {t("roles.banner.noMfa")}
        </span>
      ) : null}
    </div>
  );
}
