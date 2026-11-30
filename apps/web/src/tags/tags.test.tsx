import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { serveTicketStory, ticket, TICKET_ID } from "../ticket/test/fixtures";
import type { Ticket } from "../ticket/types";
import { CATALOG, captureRequest, serveCatalog } from "./test/fixtures";

/**
 * Tags on the work item (LIVE L12) and the tag catalog for SOC leads, against MSW: system
 * tags carry a lock and never a remove button, the picker offers only active team tags
 * (no free text), each change goes to the API and its refusals are explained, `testing`
 * shows the striped banner, and the catalog is managed by SOC leads only.
 */
function tagged(tags: string[], fields: Partial<Ticket> = {}): Ticket {
  return { ...ticket, ...fields, tags };
}

async function openTicket(current: Ticket) {
  serveTicketStory({ ticket: current });
  const rendered = await renderApp(`/tickets/${current.id}`, { entityDrawer: false });
  await screen.findByRole("heading", { level: 1, name: current.title });
  return rendered;
}

/**
 * No button acts on a system tag: the only buttons are the window's own controls (RD-027),
 * listed exactly, so any other button still fails the catalog test.
 */
const WINDOW_CONTROLS_OF_SYSTEM_TAGS = ["Collapse System tags", "Open System tags over the page"];

const header = () =>
  screen.getByRole("heading", { level: 1 }).closest("[data-page-header]") as HTMLElement;

async function tagList() {
  return within(header()).findByRole("list", { name: `Tags of ${TICKET_ID}` });
}

describe("tags in the work item header", { timeout: 20_000 }, () => {
  it("shows system tags with a lock and no remove button, team tags removable", async () => {
    serveCatalog();
    await openTicket(tagged(["migrated-history", "third-party"]));
    const list = await tagList();
    await within(list).findByText("Third party");
    const chips = within(list).getAllByRole("listitem");
    const systemTagsFirst = chips.map((chip) => chip.textContent);
    expect(systemTagsFirst).toEqual(["Migrated history(system tag)", "Third party×"]);
    expect(chips[0]?.querySelector("svg")).not.toBeNull();
    expect(within(chips[0] as HTMLElement).queryByRole("button")).toBeNull();
    expect(
      within(chips[1] as HTMLElement).getByRole("button", { name: "Remove tag Third party" }),
    ).toBeTruthy();
  });

  it("the picker offers only active team tags the item does not carry, without free text", async () => {
    serveCatalog();
    const { user } = await openTicket(tagged(["third-party"]));
    await within(header()).findByText("Third party");
    await user.click(within(header()).getByRole("button", { name: "Add tag" }));
    const picker = within(header()).getByRole("group", { name: "Add tag" });
    const offered = within(picker)
      .getAllByRole("button")
      .map((button) => button.textContent);
    expect(offered).toEqual([
      "Add the tag Phishing campaign 2026-10Invoice and payroll phishing waves of October 2026.",
      "Add the tag Regulator visibleReported to or likely to be seen by FINMA, BACS or a DORA authority.",
    ]);
    const systemOrRetiredTag = within(picker).queryByText(/Test item|Migrated history|2026-08/);
    expect(systemOrRetiredTag).toBeNull();
    const freeTextField = within(picker).queryByRole("textbox");
    expect(freeTextField).toBeNull();
  });

  it("adds a team tag by its catalog ID and shows the answer", async () => {
    serveCatalog();
    const add = captureRequest("post", `/tickets/${TICKET_ID}/tags`, 200, () =>
      tagged(["regulator-visible", "third-party"]),
    );
    const { user } = await openTicket(tagged(["third-party"]));
    await within(header()).findByText("Third party");
    await user.click(within(header()).getByRole("button", { name: "Add tag" }));
    await user.click(within(header()).getByRole("button", { name: /Regulator visible/ }));
    await within(await tagList()).findByText("Regulator visible");
    expect(add.bodies).toEqual([{ tagId: "regulator-visible" }]);
  });

  it("removes a team tag with DELETE on its ID", async () => {
    serveCatalog();
    const remove = captureRequest("delete", `/tickets/${TICKET_ID}/tags/third-party`, 200, () =>
      tagged([]),
    );
    const { user } = await openTicket(tagged(["third-party"]));
    await user.click(
      await within(header()).findByRole("button", { name: "Remove tag Third party" }),
    );
    await waitFor(() =>
      expect(within(header()).queryByRole("list", { name: `Tags of ${TICKET_ID}` })).toBeNull(),
    );
    expect(remove.urls).toHaveLength(1);
    expect(within(header()).getByText("None")).toBeTruthy();
  });

  it.each([
    [403, "forbidden", "system_tag", "System tags are set by KNOTS only."],
    [422, "validation_failed", "tag_inactive", "This tag is retired and can no longer be added."],
    [409, "conflict", "too_many_tags", "A work item carries at most 20 tags."],
    [403, "forbidden", "not_member", "You may not change the tags of this work item."],
  ])("explains a refusal (%s %s %s), never the message", async (status, code, reason, text) => {
    serveCatalog();
    captureRequest("post", `/tickets/${TICKET_ID}/tags`, status, () => ({
      code,
      message: "internal detail",
      details: { reason },
    }));
    const { user } = await openTicket(tagged([]));
    await user.click(await within(header()).findByRole("button", { name: "Add tag" }));
    await user.click(within(header()).getByRole("button", { name: /Third party/ }));
    const status_ = await within(header()).findByText(new RegExp(text.slice(0, 20)));
    expect(status_.textContent).toContain(text);
    expect(header().textContent).not.toContain("internal detail");
  });

  it("offers no tag controls to someone outside the team (and none to an auditor)", async () => {
    serveCatalog();
    serveMe(["analyst_l1"], ["network-security"], "avogel");
    await openTicket(tagged(["third-party"]));
    await within(header()).findByText("Third party");
    expect(within(header()).queryByRole("button", { name: "Add tag" })).toBeNull();
    expect(within(header()).queryByRole("button", { name: /Remove tag/ })).toBeNull();
  });

  it("shows nothing for an untagged work item the caller cannot tag", async () => {
    serveCatalog();
    serveMe(["auditor"], [], "auditor1");
    await openTicket(tagged([]));
    expect(within(header()).queryByText("Tags")).toBeNull();
  });
});

describe("the testing banner", { timeout: 20_000 }, () => {
  it("marks a work item tagged testing as a test item, not a real incident", async () => {
    serveCatalog();
    await openTicket(tagged(["testing"], { assignmentGroupId: "knots-canary", assigneeId: null }));
    const banner = within(header()).getByRole("region", { name: "Test item" });
    expect(banner.textContent).toContain("Test item: not a real incident");
    expect(banner.textContent).toMatch(/no SLA, metric, reporting duty or notification/);
    const list = await tagList();
    await within(list).findByText("Test item");
    const removeButtonOfTheTestingSystemTag = within(list).queryByRole("button");
    expect(removeButtonOfTheTestingSystemTag).toBeNull();
  });

  it("is not shown for a real work item", async () => {
    serveCatalog();
    await openTicket(tagged(["third-party"]));
    await within(header()).findByText("Third party");
    expect(within(header()).queryByRole("region", { name: "Test item" })).toBeNull();
  });

  it("works without the catalog (system tags have built-in names)", async () => {
    serveMe(["auditor"], [], "auditor1");
    serveCatalog([]);
    await openTicket(tagged(["testing"]));
    expect(within(header()).getByText("Test item: not a real incident")).toBeTruthy();
    expect(within(await tagList()).getByText("Test item")).toBeTruthy();
  });
});

describe("tag catalog page", { timeout: 20_000 }, () => {
  async function openCatalog(roles: string[], id = "pfrei") {
    serveMe(roles, ["soc-l2"], id);
    const rendered = await renderApp("/admin/tags", { entityDrawer: false });
    await screen.findByRole("heading", { level: 1, name: "Tag catalog" });
    return rendered;
  }

  it("lists team and system tags; system tags are read only", async () => {
    serveCatalog();
    await openCatalog(["soc_lead"]);
    const team = await screen.findByRole("region", { name: "Team tags" });
    const rows = within(within(team).getByRole("table")).getAllByRole("row").slice(1);
    const activeFirstThenRetired = rows.map((row) => row.querySelectorAll("td")[1]?.textContent);
    expect(activeFirstThenRetired).toEqual([
      "phishing-campaign-2026-10",
      "regulator-visible",
      "third-party",
      "phishing-campaign-2026-08",
    ]);
    expect(rows.at(-1)?.textContent).toContain("Retired");
    const system = screen.getByRole("region", { name: "System tags" });
    const onlyTheWindowsOwnControls = within(system)
      .queryAllByRole("button")
      .map((button) => button.getAttribute("aria-label"));
    expect(onlyTheWindowsOwnControls).toEqual(WINDOW_CONTROLS_OF_SYSTEM_TAGS);
    expect(within(system).getByText("testing")).toBeTruthy();
  });

  it("a SOC lead adds a team tag from the ID, label, description and colour", async () => {
    serveCatalog();
    const create = captureRequest("post", "/tags", 201, ({ json }) => ({
      ...(json as Record<string, unknown>),
      kind: "team",
      active: true,
    }));
    const { user } = await openCatalog(["soc_lead"]);
    const form = await screen.findByRole("region", { name: "New team tag" });
    const submit = within(form).getByRole("button", { name: "Add to catalog" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    await user.type(within(form).getByLabelText("ID"), "Insider-Case");
    await user.type(within(form).getByLabelText("Label"), "Insider case");
    await user.type(within(form).getByLabelText("Description"), "An employee is suspected.");
    await user.selectOptions(within(form).getByLabelText("Colour"), "danger");
    await user.click(submit);
    await within(form).findByText("Insider case added to the catalog.");
    expect(create.bodies).toEqual([
      {
        id: "insider-case",
        label: "Insider case",
        description: "An employee is suspected.",
        color: "danger",
      },
    ]);
  });

  it("explains an existing ID", async () => {
    serveCatalog();
    captureRequest("post", "/tags", 409, () => ({ code: "conflict", message: "x" }));
    const { user } = await openCatalog(["soc_lead"]);
    const form = await screen.findByRole("region", { name: "New team tag" });
    await user.type(within(form).getByLabelText("ID"), "third-party");
    await user.type(within(form).getByLabelText("Label"), "Third party");
    await user.click(within(form).getByRole("button", { name: "Add to catalog" }));
    expect((await within(form).findByRole("alert")).textContent).toBe(
      "A tag with this ID already exists.",
    );
  });

  it("a SOC lead retires a tag; only the changed field is sent", async () => {
    serveCatalog();
    const third = CATALOG.find((tag) => tag.id === "third-party");
    const update = captureRequest("patch", "/tags/third-party", 200, () => ({
      ...third,
      active: false,
    }));
    const { user } = await openCatalog(["soc_lead"]);
    await user.click(await screen.findByRole("button", { name: "Edit Third party" }));
    const dialog = screen.getByRole("dialog", { name: "Edit the tag Third party" });
    const save = within(dialog).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    await user.click(within(dialog).getByRole("checkbox", { name: /Active/ }));
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(update.bodies).toEqual([{ active: false }]);
  });

  it("is read only for analysts", async () => {
    serveCatalog();
    await openCatalog(["analyst_l2"], "rkeller");
    await screen.findByRole("region", { name: "Team tags" });
    expect(screen.getByText(/Read only: the SOC leads keep this catalog/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "New team tag" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Edit/ })).toBeNull();
  });

  it("platform admins have no access and no catalog request is made", async () => {
    const tags = serveCatalog();
    await openCatalog(["platform_admin"], "admin2");
    expect((await screen.findByRole("alert")).textContent).toMatch(/no access/);
    expect(tags.count()).toBe(0);
  });
});
