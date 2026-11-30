import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it } from "vitest";

import { apiError } from "../findings/test/helpers";
import { INCIDENT, serveQueue, stopRecording } from "../queues/test/fixtures";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { aliasesInDom, STUB } from "./test/fixtures";

afterEach(() => {
  stopRecording();
});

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

async function openQueue(path = "/queues/soc-l2") {
  const app = await renderApp(path, { entityDrawer: false });
  await within(screen.getByRole("main")).findByRole("heading", { level: 1 });
  return app;
}

describe("insider case stubs in a list", () => {
  it("shows each stub as Insider risk case with its team, state and dates only", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    const asked = serveStubs();
    await openQueue();
    const list = await screen.findByRole("list", { name: "Insider risk cases" });
    const row = within(list).getByRole("listitem");
    expect(within(row).getByRole("link", { name: STUB.id }).getAttribute("href")).toBe(
      `/insider-cases/${STUB.id}`,
    );
    expect(within(row).getByText("Insider risk case")).toBeTruthy();
    expect(within(row).getByText("Investigating")).toBeTruthy();
    expect(row.querySelectorAll("time")).toHaveLength(2);
    const workItemTable = screen.getByRole("table");
    expect(within(workItemTable).getByText(INCIDENT.id)).toBeTruthy();
    expect(aliasesInDom()).toEqual([]);
    const listQueryNarrowedToInsiderCases = asked.at(-1);
    expect(listQueryNarrowedToInsiderCases?.getAll("type")).toEqual(["insider_case"]);
    expect(listQueryNarrowedToInsiderCases?.get("status")).toBe("open");
  });

  it("asks for no stub when the view's type filter leaves insider cases out", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    const asked = serveStubs();
    await openQueue("/queues/soc-l2?type=incident");
    await within(screen.getByRole("main")).findByRole("table");
    expect(asked).toHaveLength(0);
    expect(screen.queryByRole("list", { name: "Insider risk cases" })).toBeNull();
  });

  it("asks for no stub on a filter a stub does not carry (priority)", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    const asked = serveStubs();
    await openQueue("/queues/soc-l2?priority=high");
    await within(screen.getByRole("main")).findByRole("table");
    expect(asked).toHaveLength(0);
  });

  it("degrades only the stub rows when the stub route fails", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    serveStubs(503);
    await openQueue();
    expect(await screen.findByTestId("insider-stub-rows-error")).toBeTruthy();
    expect(within(screen.getByRole("table")).getByText(INCIDENT.id)).toBeTruthy();
    expect(screen.queryByText(/Demo Employee C/)).toBeNull();
  });

  it("refuses a stub answer that is not a stub (validated with the generated schema)", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    serveStubs(200, [{ ...STUB, id: "SEC-INC-48198", type: "incident" }]);
    await openQueue();
    expect(await screen.findByTestId("insider-stub-rows-error")).toBeTruthy();
    expect(screen.queryByText("SEC-INC-48198")).toBeNull();
  });

  it("never shows a title from the API: the row's title is the catalog's", async () => {
    serveQueue({ tickets: { "soc-l2": [INCIDENT] } });
    serveStubs(200, [{ ...STUB, title: "Demo Employee C copied a list" }]);
    await openQueue();
    const list = await screen.findByRole("list", { name: "Insider risk cases" });
    expect(within(list).getByText("Insider risk case")).toBeTruthy();
    expect(aliasesInDom()).toEqual([]);
  });

  it("shows no stub rows on a personal queue", async () => {
    serveQueue({ tickets: { mine: [INCIDENT] } });
    const asked = serveStubs();
    await openQueue("/queues/mine");
    await waitFor(() => expect(screen.getByRole("table")).toBeTruthy());
    expect(asked).toHaveLength(0);
  });
});
