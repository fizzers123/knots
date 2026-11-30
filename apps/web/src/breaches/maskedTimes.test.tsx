import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import {
  assessment,
  BREACH,
  discovery,
  draft,
  notice,
  serveBreach,
  signOff,
  type BreachWorld,
} from "./test/fixtures";

const AUDITOR = { id: "aweber", roles: ["auditor"], groups: [] };
const DECIDED = "2026-10-27T10:47:00Z";
/** `DECIDED` as the page shows it in the tests' time zone (Zurich, UTC+1 in October). */
const SHOWN = "11:47";
const CORRECTION = {
  previousAt: "2026-10-27T08:12:00Z",
  correctedAt: "2026-10-27T07:42:00Z",
  reason: "The processor's first mail reached the DPO earlier than noted.",
  requestedBy: "dpo-ch-1",
  approvedBy: "dpo-ch-2",
};

function world(withheld: boolean): BreachWorld {
  const at = withheld ? null : DECIDED;
  const named = (field: string) => (withheld ? [field] : []);
  return {
    ticket: { state: "notifying" },
    assessment: assessment({
      assessedAt: at,
      signOff: signOff({ status: "approved", decidedBy: "dpo-ch-2", decidedAt: at }),
      maskedFields: withheld ? ["assessedAt", "signOff.decidedAt"] : [],
    }),
    discovery: discovery({
      corrections: [{ ...CORRECTION, appliedAt: at }],
      maskedFields: named("corrections.appliedAt"),
    }),
    drafts: [
      draft({
        status: "approved",
        decidedBy: "dpo-ch-2",
        decidedAt: at,
        maskedFields: named("decidedAt"),
      }),
    ],
    notices: [
      notice({
        status: "approved",
        decidedBy: "dpo-ch-2",
        decidedAt: at,
        maskedFields: named("decidedAt"),
      }),
    ],
  };
}

async function open(withheld: boolean): Promise<HTMLElement> {
  serveBreach(world(withheld), AUDITOR);
  await renderApp(`/tickets/${BREACH}`);
  const panel = await screen.findByTestId("breach-panel");
  await within(panel).findByTestId("sign-off");
  await within(panel).findByTestId("discovery-correction");
  await within(panel).findByTestId("breach-drafts");
  return panel;
}

const PARTS = [
  "assessment-view",
  "sign-off",
  "discovery-correction",
  "breach-drafts",
  "breach-notices",
];

/**
 * AN-107: where a breach masks its dates for the reader, the times the API withholds and
 * names in `maskedFields` show the CID placeholder: the revision's save, the sign-off, the
 * correction applied, the draft's and the notice's decision. Decided from the list only.
 */
const SUITE = "withheld breach times (AN-107)";

describe(SUITE, { timeout: 20_000 }, () => {
  it("shows the placeholder for each withheld time", async () => {
    const panel = await open(true);
    for (const part of ["sign-off", "discovery-correction"]) {
      expect(within(panel).getByTestId(part).querySelector("[data-cid-masked]")).not.toBeNull();
    }
    const drafts = within(panel).getByTestId("breach-drafts");
    expect(await within(drafts).findByText(/Decided by/)).toBeTruthy();
    expect(drafts.querySelector("[data-cid-masked]")).not.toBeNull();
    const notices = await within(panel).findByTestId("breach-notices");
    expect(await within(notices).findByText(/Decided by/)).toBeTruthy();
    expect(notices.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(panel.textContent).not.toContain(SHOWN);
  });

  it("shows every time where nothing is withheld", async () => {
    const panel = await open(false);
    const notices = await within(panel).findByTestId("breach-notices");
    await within(notices).findByText(/Decided by/);
    for (const part of PARTS) {
      const found = within(panel).queryByTestId(part);
      expect(found?.querySelector("[data-cid-masked]") ?? null).toBeNull();
    }
    expect(panel.textContent).toContain(SHOWN);
  });
});
