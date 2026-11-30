import type { Translate } from "../i18n";
import type { Crumb } from "../ui";
import { PORTAL_PATHS } from "./paths";

/**
 * "Portal › …" for a page below the start page (ADR 0020 U3): every page starts with
 * "Portal", the sidebar group, linked to the start page; the start page itself names it
 * without a link.
 */
export function portalCrumbs(t: Translate, ...rest: readonly Crumb[]): Crumb[] {
  return [{ label: t("portal.crumb"), href: PORTAL_PATHS.portal }, ...rest];
}
