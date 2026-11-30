import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { serveQueue, stopRecording, ticket } from "./test/fixtures";

afterEach(() => stopRecording());

const UNASSIGNED = ticket({ id: "SEC-INC-48392", type: "incident", state: "new" });
const MASKED_ASSIGNEE = ticket({
  id: "SEC-INC-48393",
  type: "incident",
  state: "new",
  classification: "cid",
  assigneeId: null,
  cidFields: ["assigneeId"],
  maskedFields: ["assigneeId"],
});

const assignTo = (id: string) => ({ name: `Assign to me: ${id}` });
const actionsOf = (id: string) => ({ name: `Actions: ${id}` });

describe("a row with a masked assignment (AN-085)", () => {
  it("shows the placeholder and offers no Assign to me, unlike an unassigned row", async () => {
    serveQueue({ tickets: { "soc-l2": [UNASSIGNED, MASKED_ASSIGNEE] } });
    const { user } = await renderApp("/queues/soc-l2", { entityDrawer: false });
    const main = screen.getByRole("main");

    await user.click(await within(main).findByRole("button", actionsOf(UNASSIGNED.id)));
    expect(within(main).getByRole("button", assignTo(UNASSIGNED.id))).toBeTruthy();

    const link = within(main).getByRole("link", { name: MASKED_ASSIGNEE.id });
    const row = link.closest("tr") as HTMLElement;
    expect(row.textContent).toContain("Client data masked");
    const menu = within(main).queryByRole("button", actionsOf(MASKED_ASSIGNEE.id));
    if (menu !== null) await user.click(menu);
    expect(within(main).queryByRole("button", assignTo(MASKED_ASSIGNEE.id))).toBeNull();
  });
});
