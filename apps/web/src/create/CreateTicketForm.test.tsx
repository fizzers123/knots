import { operations } from "@vibesoar/contracts-ts";
import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { latestExpiry, localDate } from "./form";

const session = operations.getMe?.response as {
  user: { id: string; displayName: string; roles: string[]; groupIds?: string[] };
};

function serveMe(id: string, roles: string[], groupIds: string[] = []) {
  server.use(
    http.get(apiUrl("/me"), () =>
      HttpResponse.json({ ...session, user: { id, displayName: id, roles, groupIds } }),
    ),
  );
}

/** Records the createTicket bodies and answers with the contract's example ticket. */
function recordCreates(status = 201) {
  const bodies: unknown[] = [];
  server.use(
    http.post(apiUrl("/tickets"), async ({ request }) => {
      bodies.push(await request.json());
      return status === 201
        ? HttpResponse.json(operations.createTicket?.response as Record<string, unknown>, {
            status,
          })
        : HttpResponse.json({ code: "forbidden", message: "Forbidden" }, { status });
    }),
  );
  return bodies;
}

describe("choosing a type", () => {
  it("lists the types the role may open by hand", async () => {
    await renderApp("/create");
    const main = screen.getByRole("main");
    expect(
      await within(main).findByRole("heading", { level: 1, name: "Create a work item" }),
    ).toBeTruthy();
    const links = within(main)
      .getAllByRole("link")
      .map((link) => link.textContent);
    expect(links).toEqual([
      "Incident (Case)",
      "Threat hunt (Case)",
      "Problem (Case)",
      "Vulnerability (Task)",
    ]);
  });

  it("tells a role without ticket.create that it creates nothing here", async () => {
    serveMe("admin1", ["platform_admin"]);
    await renderApp("/create");
    expect(
      await screen.findByText(
        "Your role does not open work items by hand. Use the menu to reach the views you can use.",
      ),
    ).toBeTruthy();
  });

  it("refuses a type outside the role's list", async () => {
    const bodies = recordCreates();
    await renderApp("/create/finding");
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Your role cannot open this type of work item by hand. Choose another type.",
    );
    expect(screen.queryByRole("button", { name: /Create/ })).toBeNull();
    expect(bodies).toEqual([]);
  });
});

describe("the creation form", () => {
  it("validates on the client, then sends the contract body and opens the new work item", async () => {
    const bodies = recordCreates();
    const { user, router } = await renderApp("/create/incident");
    const main = screen.getByRole("main");
    expect(
      await within(main).findByRole("heading", { level: 1, name: "New Incident" }),
    ).toBeTruthy();
    /** The caller's own team is preselected once the teams are loaded. */
    const team = within(main).getByLabelText(/^Team/) as HTMLSelectElement;
    await waitFor(() => expect(team.value).toBe("soc-l2"));

    await user.click(within(main).getByRole("button", { name: "Create Incident" }));
    expect((await within(main).findByRole("alert")).textContent).toBe(
      "Correct 2 fields to continue.",
    );
    const title = within(main).getByLabelText(/^Title/);
    expect(title.getAttribute("aria-invalid")).toBe("true");
    expect(title.getAttribute("aria-describedby")).toBeTruthy();
    expect(within(main).getByText("Enter a title.")).toBeTruthy();
    expect(within(main).getByText("Choose a priority.")).toBeTruthy();
    expect(bodies).toEqual([]);

    await user.type(title, "Suspicious PowerShell on LAPTOP-ZH-0412");
    await user.selectOptions(within(main).getByLabelText(/^Priority/), "high");
    await user.selectOptions(within(main).getByLabelText("Classification"), "confidential");
    await user.type(within(main).getByLabelText("Description"), "Seen by Defender.");
    await user.click(await within(main).findByLabelText("Client Workplace (AA-1042)"));
    await user.click(within(main).getByRole("button", { name: "Create Incident" }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/tickets/SEC-INC-48213"));
    expect(bodies).toEqual([
      {
        type: "incident",
        title: "Suspicious PowerShell on LAPTOP-ZH-0412",
        priority: "high",
        classification: "confidential",
        assignmentGroupId: "soc-l2",
        descriptionMd: "Seen by Defender.",
        serviceIds: ["AA-1042"],
      },
    ]);
  });

  it("previews the description through the server", async () => {
    const { user } = await renderApp("/create/problem");
    const main = screen.getByRole("main");
    await user.type(await within(main).findByLabelText("Description"), "See #88");
    await user.click(within(main).getByRole("tab", { name: "Preview" }));
    expect(within(main).getByRole("tab", { name: "Preview" }).getAttribute("aria-selected")).toBe(
      "true",
    );
    const panel = within(main).getByRole("tabpanel", { name: "Preview" });
    expect(await within(panel).findByRole("link", { name: "#88" })).toBeTruthy();
    await user.keyboard("{ArrowLeft}");
    const writeTabReachedByArrowKey = within(main).getByRole("tab", { name: "Write" });
    expect(document.activeElement).toBe(writeTabReachedByArrowKey);
  });

  it("shows the server's refusal without its message and keeps the input", async () => {
    recordCreates(403);
    const { user, router } = await renderApp("/create/incident");
    const main = screen.getByRole("main");
    const title = await within(main).findByLabelText(/^Title/);
    await user.type(title, "Lateral movement");
    await user.selectOptions(within(main).getByLabelText(/^Priority/), "medium");
    await waitFor(() =>
      expect((within(main).getByLabelText(/^Team/) as HTMLSelectElement).value).toBe("soc-l2"),
    );
    await user.click(within(main).getByRole("button", { name: "Create Incident" }));
    expect((await within(main).findByRole("alert")).textContent).toBe(
      "You are not allowed to create this work item with these values.",
    );
    expect((title as HTMLInputElement).value).toBe("Lateral movement");
    expect(router.state.location.pathname).toBe("/create/incident");
  });

  it("asks a SOC lead for an exception expiry within 12 months", async () => {
    serveMe("kzimmermann", ["soc_lead"], ["soc-l2"]);
    const bodies = recordCreates();
    const { user } = await renderApp("/create/security_exception");
    const main = screen.getByRole("main");
    await user.type(await within(main).findByLabelText(/^Title/), "Legacy Payments Hub server");
    await user.selectOptions(within(main).getByLabelText(/^Priority/), "medium");
    const expiry = within(main).getByLabelText(/^Expiry/) as HTMLInputElement;
    expect(expiry.min).toBe(localDate(new Date()));
    expect(expiry.max).toBe(latestExpiry(new Date()));
    await waitFor(() =>
      expect((within(main).getByLabelText(/^Team/) as HTMLSelectElement).value).toBe("soc-l2"),
    );

    await user.click(within(main).getByRole("button", { name: "Create Exception" }));
    expect(await within(main).findByText("Choose a date.")).toBeTruthy();

    const tooLate = new Date();
    tooLate.setMonth(tooLate.getMonth() + 13);
    await user.type(expiry, localDate(tooLate));
    await user.click(within(main).getByRole("button", { name: "Create Exception" }));
    expect(await within(main).findByText("An exception lasts at most 12 months.")).toBeTruthy();
    expect(bodies).toEqual([]);

    await user.clear(expiry);
    await user.type(expiry, latestExpiry(new Date()));
    await user.click(within(main).getByRole("button", { name: "Create Exception" }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({
      type: "security_exception",
      dueAt: new Date(`${latestExpiry(new Date())}T23:59:59`).toISOString(),
    });
  });
});
