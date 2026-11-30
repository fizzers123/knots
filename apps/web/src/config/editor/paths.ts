import { adminRoutePaths } from "../../admin/paths";

/**
 * The matrix editor's path (CF-031), under Admin → Access configuration.
 */
export const editorRoutePath = `${adminRoutePaths.accessConfig}/$domain/editor` as const;
