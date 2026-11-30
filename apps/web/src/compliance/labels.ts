import type { Translate } from "../i18n";

/**
 * The name of the frameworks page, as the sidebar shows it (docs/history/redesign/REDESIGN_BACKLOG.md section 2,
 * RD-003's `groupSidebar`): "NIS2 measures" while exactly one control framework exists
 * (the first word of its name), "Control frameworks" with none, two or more, or while the
 * list loads. The breadcrumb, the page title and the sidebar entry read the same.
 */
export function frameworksPageLabel(
  frameworks: readonly { name: string }[] | undefined,
  t: Translate,
): string {
  const only = frameworks?.length === 1 ? frameworks[0] : undefined;
  const short = only?.name.trim().split(/\s+/, 1)[0];
  return short === undefined || short === ""
    ? t("shell.nav.complianceFrameworks")
    : t("compliance.frameworks.measures", { framework: short });
}
