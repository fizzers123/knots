import type { PageLink } from "../home/menu";
import { signalsPath, suppressionsPath } from "./paths";

export const SIGNALS_PAGE_ID = "signals";
export const SUPPRESSIONS_PAGE_ID = "suppressions";

/** The two policy actions the entries need (`MENU_ACTIONS` of src/home/policy.ts). */
export type SuppressionsMenuAction = "signal.read" | "suppression.read";

/**
 * The entries the caller may open, Signals first; `allows` is the menu's policy mirror.
 *
 * The sidebar entries of the signal and suppression pages (FT-092), under My work. Each is
 * shown to the roles the policy lets read it (deny by default, src/home/policy.ts, which
 * policy.test.ts checks against the golden snapshot of the policy):
 * - Signals (`/signals`): `signal.read`. Detection teams and SOC leads list the unlinked
 *   ones too; approvers and internal audit only the signals of work items they read;
 * - Suppressions (`/suppressions`): `suppression.read`. Analysts the ones of their work
 *   items; SOC leads and internal audit all of them.
 * The API decides every request again; the menu only hides what it would refuse.
 */
export function suppressionsMenuLinks(
  allows: (action: SuppressionsMenuAction) => boolean,
): PageLink[] {
  const links: PageLink[] = [];
  if (allows("signal.read")) {
    links.push({
      kind: "page",
      id: SIGNALS_PAGE_ID,
      to: signalsPath,
      labelKey: "suppressions.nav.signals",
    });
  }
  if (allows("suppression.read")) {
    links.push({
      kind: "page",
      id: SUPPRESSIONS_PAGE_ID,
      to: suppressionsPath,
      labelKey: "suppressions.nav.suppressions",
    });
  }
  return links;
}
