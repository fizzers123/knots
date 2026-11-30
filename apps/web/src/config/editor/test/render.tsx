import { appCatalogs, buildCatalogs, CORE_CATALOGS, type Catalogs } from "../../../i18n";
import { featureMessageModules } from "../../../i18n/registry";
import { featureRouteModules } from "../../../shell/registry";
import { renderApp } from "../../../shell/test/render";
import { messages as configMessages } from "../../messages";
import { editorMessages } from "../messages";
import { editorRoutes } from "../routes";

/**
 * Renders the app with the matrix editor's route and strings registered. CF-030's
 * `src/config/routes.tsx` and `src/config/messages.ts` register them once the wiring of the
 * CF-031 report ("Contract change needed") is applied; until then the tests add them here,
 * and once it is, they use the app's own registration.
 *
 * `wired`: the editor's strings are already in CF-030's catalog (and so its route in its routes).
 */
const wired = "config.editor.page.title" in configMessages.en;

export function editorCatalogs(): Catalogs {
  if (wired) return appCatalogs();
  return buildCatalogs(CORE_CATALOGS, {
    ...featureMessageModules,
    "../config/messages.ts": {
      messages: { ...configMessages, en: { ...configMessages.en, ...editorMessages.en } },
    },
  });
}

export function renderEditor(path = "/admin/access-config/rbac/editor") {
  return renderApp(path, {
    entityDrawer: false,
    catalogs: editorCatalogs(),
    ...(wired
      ? {}
      : {
          featureModules: {
            ...featureRouteModules,
            "../config-editor/routes.tsx": { routes: editorRoutes },
          },
        }),
  });
}
