import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, serveMe } from "../findings/test/helpers";
import { INSIDER_CASES_PATH } from "../home/menu";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { insiderRoutePaths } from "./paths";
import { aliasesInDom, STUB } from "./test/fixtures";

function serveStubs(status = 200, items: unknown[] = [STUB]): URLSearchParams[] {
  const asked: URLSearchParams[] = [];
  server.use(
    http.get(apiUrl("/ticket-stubs"), ({ request }) => {
      asked.push(new URL(request.url).searchParams);
      return status === 200
        ? HttpResponse.json({ items, nextCursor: null })
        : HttpResponse.json(apiError("internal", "Demo Employee C u10227"), { status });
    }),
  );
  return asked;
}

function serveGroups(status = 200): void {
  server.use(
    http.get(apiUrl("/assignment-groups"), () =>
      status === 200
        ? HttpResponse.json([
            {
              id: "insider-risk",
              name: "Insider Risk",
              capability: "ueba",
              topic: "detection_response",
              members: [],
            },
            {
              id: "soc-l2",
              name: "SOC L2",
              capability: "detection",
              topic: "detection_response",
              members: [],
            },
          ])
        : HttpResponse.json(apiError("internal", "x"), { status }),
    ),
  );
}

async function openCases() {
  serveMe(["hr_case_officer"], ["hr-er"], "hbaer");
  const app = await renderApp(insiderRoutePaths.cases, { entityDrawer: false });
  await within(screen.getByRole("main")).findByRole("heading", {
    level: 1,
    name: "Insider risk cases",
  });
  return app;
}

describe("the insider cases page (AN-041)", () => {
  it("is where the menu links", () => {
    expect(insiderRoutePaths.cases).toBe(INSIDER_CASES_PATH);
  });

  it("lists the reader's cases as stubs, each linked to its case page", async () => {
    const asked = serveStubs();
    await openCases();
    const list = await screen.findByRole("list", { name: "Insider risk cases" });
    const row = within(list).getByRole("listitem");
    expect(within(row).getByRole("link", { name: STUB.id }).getAttribute("href")).toBe(
      `/insider-cases/${STUB.id}`,
    );
    expect(within(row).getByText("Insider risk case")).toBeTruthy();
    expect(within(row).getByText("Investigating")).toBeTruthy();
    expect(row.querySelectorAll("time")).toHaveLength(2);
    expect(aliasesInDom()).toEqual([]);
    const query = asked.at(-1);
    expect(query?.getAll("type")).toEqual(["insider_case"]);
    expect(query?.get("status")).toBe("open");
    const noFilterByAPersonATextOrATag = ["limit", "status", "type"];
    expect([...(query?.keys() ?? [])].sort()).toEqual(noFilterByAPersonATextOrATag);
  });

  it("shows the team's name, not its id (AN-047)", async () => {
    serveStubs();
    serveGroups();
    await openCases();
    const list = await screen.findByRole("list", { name: "Insider risk cases" });
    const row = within(list).getByRole("listitem");
    expect(await within(row).findByText("Insider Risk")).toBeTruthy();
    expect(within(row).queryByText("insider-risk")).toBeNull();
  });

  it("shows the team's id while the names are not there", async () => {
    serveStubs();
    serveGroups(500);
    await openCases();
    const list = await screen.findByRole("list", { name: "Insider risk cases" });
    const row = within(list).getByRole("listitem");
    expect(within(row).getByText("insider-risk")).toBeTruthy();
  });

  it("asks for the closed or all cases by the status filter only", async () => {
    const asked = serveStubs();
    const { user } = await openCases();
    await screen.findByRole("list", { name: "Insider risk cases" });
    await user.selectOptions(screen.getByLabelText("Show"), "all");
    await waitFor(() => expect(asked.at(-1)?.get("status")).toBe("all"));
    await user.selectOptions(screen.getByLabelText("Show"), "closed");
    await waitFor(() => expect(asked.at(-1)?.get("status")).toBe("closed"));
  });

  it("says so when there is no case to show", async () => {
    serveStubs(200, []);
    await openCases();
    expect(await screen.findByText("No insider risk case to show you.")).toBeTruthy();
    expect(screen.queryByRole("list", { name: "Insider risk cases" })).toBeNull();
  });

  it("shows one line when the list fails, never the API's text", async () => {
    serveStubs(500);
    await openCases();
    expect(await screen.findByTestId("insider-cases-error")).toBeTruthy();
    expect(document.body.textContent).not.toContain("u10227");
  });

  it("refuses a stub that breaks the contract (the generated schema)", async () => {
    serveStubs(200, [{ ...STUB, state: "<script>" }]);
    await openCases();
    expect(await screen.findByTestId("insider-cases-error")).toBeTruthy();
  });
});
