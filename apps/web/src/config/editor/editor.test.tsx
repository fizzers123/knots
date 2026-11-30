import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { serveMe } from "../../findings/test/helpers";
import { applyTheme } from "../../shell/theme";
import { serveConfig, SHA } from "../test/fixtures";
import { committed, DOCS, refused, serveProposal } from "./test/fixtures";
import { renderEditor } from "./test/render";

/**
 * CF-031: the matrix editor. A platform admin changes a cell, sees the one-line diff and
 * proposes it; the body is exactly the documents the forms wrote (whole texts, one
 * trailing newline) with the base commit and the message. A refusal lists its paths and
 * marks the cell; the switch off, a moved branch and the other roles are explained.
 */
const MESSAGE = "Grant need-to-know hr to Insider Risk (C14)";

type Answer = Parameters<typeof serveProposal>[0];

async function open(answer: Answer, roles: string[] = ["platform_admin"]) {
  serveMe(roles, [], "admin1");
  serveConfig();
  const recorded = serveProposal(answer);
  const rendered = await renderEditor();
  const main = screen.getByRole("main");
  await within(main).findByRole("heading", { level: 1, name: "Matrix editor" });
  return { ...rendered, main, recorded };
}

interface Body {
  baseCommitSha: string;
  documents: { path: string; text: string }[];
  commitMessage: string;
}

describe("the matrix editor", () => {
  it("demo v2 (C14): one checkbox, one line of attributes.yaml, proposed as admin1", async () => {
    const { user, main, recorded } = await open(committed());
    const hr = await within(main).findByRole("group", {
      name: "Need-to-know hr: Teams that hold it",
    });
    await user.click(within(hr).getByRole("checkbox", { name: "insider-risk" }));
    await user.click(within(hr).getByRole("button", { name: /^Apply/ }));

    const diff = within(main).getByRole("region", {
      name: "Changes in config/rbac/attributes.yaml",
    });
    expect(diff.textContent).toContain("-     grantedToTeams: [] # today nobody holds it");
    expect(diff.textContent).toContain(
      "+     grantedToTeams: [insider-risk] # today nobody holds it",
    );

    await user.type(within(main).getByRole("textbox", { name: "Commit message" }), MESSAGE);
    await user.click(within(main).getByRole("button", { name: "Propose" }));
    await within(main).findByText(/Committed as you and synced: version 4 is Validated/);
    expect(within(main).getByRole("link", { name: /v4|version 4/i })).toBeTruthy();

    const [body] = recorded.bodies as Body[];
    expect(body?.baseCommitSha).toBe(SHA.v3);
    expect(body?.commitMessage).toBe(MESSAGE);
    expect(body?.documents.map((d) => d.path)).toEqual(["config/rbac/attributes.yaml"]);
    expect(body?.documents[0]?.text).toBe(
      DOCS.attributes.replace("grantedToTeams: []", "grantedToTeams: [insider-risk]"),
    );
  });

  it("edits a cell of the matrix, shows a refusal at its path and marks the cell it names", async () => {
    const { user, main, recorded } = await open(
      refused("roles.platform_admin.actions.ticket.read", "business_action_for_admin", "G6"),
    );
    await user.click(
      await within(main).findByRole("button", {
        name: "platform_admin, ticket.read: not granted",
      }),
    );
    const form = within(main).getByRole("group", { name: "platform_admin · ticket.read" });
    await user.selectOptions(within(form).getByRole("combobox", { name: "Scope" }), "global");
    await user.click(within(form).getByRole("button", { name: "Apply" }));
    const diff = within(main).getByRole("region", { name: "Changes in config/rbac/roles.yaml" });
    expect(diff.textContent).toContain("+       ticket.read: global");

    await user.type(
      within(main).getByRole("textbox", { name: "Commit message" }),
      "Platform admins read tickets",
    );
    await user.click(within(main).getByRole("button", { name: "Propose" }));
    const alert = await within(main).findByText(/refused the documents\. Nothing was written/);
    const table = within(alert.closest("div") as HTMLElement).getByRole("table", {
      name: "Refusals",
    });
    expect(table.textContent).toContain("roles.platform_admin.actions.ticket.read");
    expect(table.textContent).toContain("business_action_for_admin");
    expect(table.textContent).toContain("G6");
    const cell = within(main).getByRole("button", { name: "platform_admin, ticket.read: global" });
    expect(cell.getAttribute("data-refused")).toBe("true");
    expect(recorded.bodies).toHaveLength(1);
  });

  it("an inherited cell becomes the role's own grant; it cannot be removed there", async () => {
    const { user, main } = await open(committed());
    await user.click(
      await within(main).findByRole("button", {
        name: "incident_responder, ticket.read: provenance",
      }),
    );
    const form = within(main).getByRole("group", { name: "incident_responder · ticket.read" });
    expect(form.textContent).toContain("Inherited from analyst_l1");
    const none = within(form).getByRole("option", { name: "Not granted" }) as HTMLOptionElement;
    expect(none.disabled).toBe(true);
  });

  it("does not send without a change or a valid message", async () => {
    const { user, main, recorded } = await open(committed());
    const propose = await within(main).findByRole("button", { name: "Propose" });
    expect((propose as HTMLButtonElement).disabled).toBe(true);
    const hr = within(main).getByRole("group", { name: "Need-to-know hr: Teams that hold it" });
    await user.click(within(hr).getByRole("checkbox", { name: "insider-risk" }));
    await user.click(within(hr).getByRole("button", { name: /^Apply/ }));
    await user.type(within(main).getByRole("textbox", { name: "Commit message" }), "short");
    await user.click(propose);
    expect(within(main).getByText("At least 10 characters.")).toBeTruthy();
    expect(recorded.bodies).toHaveLength(0);
    await user.click(within(main).getByRole("button", { name: "Discard changes" }));
    expect(within(main).getByText("No change yet.")).toBeTruthy();
  });

  it.each([
    [{ status: 404 }, /switched off in this deployment/],
    [{ status: 409, reason: "stale_base" }, /changed in git since you opened the editor/],
  ])("explains %o and keeps the edit", async (answer, text) => {
    const { user, main } = await open(answer);
    const hr = await within(main).findByRole("group", {
      name: "Need-to-know hr: Teams that hold it",
    });
    await user.click(within(hr).getByRole("checkbox", { name: "insider-risk" }));
    await user.click(within(hr).getByRole("button", { name: /^Apply/ }));
    await user.type(within(main).getByRole("textbox", { name: "Commit message" }), MESSAGE);
    await user.click(within(main).getByRole("button", { name: "Propose" }));
    await within(main).findByText(text);
    expect(
      within(main).getByRole("region", { name: "Changes in config/rbac/attributes.yaml" }),
    ).toBeTruthy();
  });

  it.each([
    ["soc_lead", /Only platform admins author access rules/],
    ["auditor", /Only platform admins author access rules/],
    ["approver", /Only platform admins author access rules/],
    ["analyst_l1", /Your role has no access to it/],
  ])("%s cannot author access rules", async (role, text) => {
    const { main } = await open(committed(), [role]);
    await waitFor(() => expect(within(main).queryByRole("alert")?.textContent ?? "").toMatch(text));
    expect(within(main).queryByRole("button", { name: "Propose" })).toBeNull();
  });
});

describe.each(["light", "dark"] as const)("matrix editor accessibility, %s theme", (theme) => {
  beforeEach(() => applyTheme(theme));
  afterEach(() => applyTheme("system"));

  it("names, labels, unique ids, one h1 and no skipped levels, no inline style", async () => {
    const { main } = await open(committed());
    await within(main).findByRole("button", { name: "Propose" });
    for (const role of ["button", "link", "combobox", "checkbox", "textbox", "table", "region"]) {
      const all = within(main).queryAllByRole(role);
      const named = within(main).queryAllByRole(role, { name: /\S/ });
      expect(named.length, role).toBe(all.length);
    }
    for (const control of main.querySelectorAll("input, select, textarea")) {
      const id = control.getAttribute("id");
      const labelled =
        (id !== null && document.querySelector(`label[for="${id}"]`) !== null) ||
        control.closest("label") !== null;
      expect(labelled, control.outerHTML).toBe(true);
    }
    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    const levels = [...main.querySelectorAll("h1, h2, h3, h4")].map((h) => Number(h.tagName[1]));
    expect(levels.filter((level) => level === 1)).toHaveLength(1);
    levels.forEach((level, index) => {
      const previous = levels[index - 1];
      if (previous !== undefined) expect(level).toBeLessThanOrEqual(previous + 1);
    });
    expect(main.querySelector("[style]")).toBeNull();
  });
});
