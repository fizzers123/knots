import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";

import { I18nProvider } from "../../i18n";
import { WindowGroup } from "../windowGroup";

/**
 * Renders kit components with the catalog (strict in tests: a string outside the catalog
 * throws) inside their own window group, so tests never share an active window.
 */
export function renderUi(ui: ReactElement) {
  const user = userEvent.setup();
  const result = render(
    <I18nProvider>
      <WindowGroup>{ui}</WindowGroup>
    </I18nProvider>,
  );
  return { ...result, user };
}
