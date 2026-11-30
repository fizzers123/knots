import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";

import { I18nProvider, type Catalogs } from "../../i18n";
import { createQueryClient } from "../../shell/queryClient";
import { AccessPollingProvider } from "../hooks";
import type { AccessSession } from "../sessions";

export const FAST_POLL = { progressMs: 40, activeMs: 40 };

/**
 * Renders access components with the providers the shell would give them, and builds
 * valid AccessSession bodies relative to the real clock.
 */
export function renderAccess(ui: ReactNode, options: { catalogs?: Catalogs } = {}) {
  const queryClient = createQueryClient({ retry: false });
  const user = userEvent.setup();
  const result = render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider {...(options.catalogs === undefined ? {} : { catalogs: options.catalogs })}>
        <AccessPollingProvider intervals={FAST_POLL}>{ui}</AccessPollingProvider>
      </I18nProvider>
    </QueryClientProvider>,
  );
  return { ...result, user, queryClient };
}

const MINUTE = 60_000;

export function makeSession(overrides: Partial<AccessSession> = {}): AccessSession {
  const now = Date.now();
  return {
    id: "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
    ticketId: "SEC-INC-48213",
    targetEntityId: "device:fs-zh01",
    role: "server-admin",
    pamProvider: "cyberark",
    account: "adm-rkeller",
    method: "rdp_via_pam",
    status: "active",
    startedAt: new Date(now - 10 * MINUTE).toISOString(),
    expiresAt: new Date(now + 50 * MINUTE).toISOString(),
    endedAt: null,
    endReason: null,
    recordingRef: "psm-rec-20261027-0001",
    reviewRequired: false,
    reviewedBy: null,
    createdAt: new Date(now - 11 * MINUTE).toISOString(),
    ...overrides,
  };
}
