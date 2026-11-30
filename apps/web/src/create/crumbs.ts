import { useT } from "../i18n";
import { routePaths } from "../shell/paths";
import type { Crumb } from "../ui";

/**
 * The breadcrumb of the create pages (RD-027): "New › Create a work item", because the
 * chooser is reached from New ▾ in the top bar, not from the sidebar.
 *
 * "New › Create a work item": New ▾ in the top bar is where the chooser is reached.
 */
export function useCreateCrumbs(): { chooser: Crumb[]; form: (title: string) => Crumb[] } {
  const t = useT();
  const root = { label: t("shell.new.button") };
  const title = t("create.chooser.title");
  return {
    chooser: [root, { label: title }],
    form: (current) => [root, { label: title, href: routePaths.create }, { label: current }],
  };
}
