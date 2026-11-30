import { screen, waitFor, within } from "@testing-library/react";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { redirectHref } from "./Redirect";
import { serveLegacyMapping } from "./test/legacy";
import { json } from "./test/fixtures";

/**
 * The old Sources, Flows and Connectors URLs (ADR 0021 section 8, NB-070): each redirects
 * to Platform › Capabilities or to the notebook that continues it, through NB-017's
 * mapping. Ids are checked with their patterns before they are asked for or become a
 * link (GP-013), and the mapping's answer is checked again.
 */
const main = () => screen.getByRole("main");
const NB = "/admin/capabilities/detection/notebooks";

async function land(path: string) {
  serveMe(["platform_admin"], [], "admin2");
  serveLegacyMapping();
  const rendered = await renderApp(path, { entityDrawer: false });
  return rendered;
}

function legacyRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.includes("/notebooks/legacy"));
}

describe("every old URL redirects to the right page", { timeout: 20_000 }, () => {
  it.each([
    ["/admin/sources", "/admin/capabilities", ""],
    ["/admin/flows", "/admin/capabilities", ""],
    ["/admin/connectors", "/admin/capabilities", ""],
    ["/admin/flows/defender-xdr", `${NB}/silver-defender-xdr`, "?flow=defender-xdr"],
    [
      "/admin/flows/defender-xdr/versions/4",
      `${NB}/silver-defender-xdr`,
      "?view=version&version=4&flow=defender-xdr",
    ],
    [
      "/admin/flows/defender-xdr/diff?from=2&to=4",
      `${NB}/silver-defender-xdr`,
      "?view=diff&from=2&to=4&flow=defender-xdr",
    ],
    ["/admin/connectors/defender-xdr", `${NB}/bronze-defender-xdr`, "?connector=defender-xdr"],
    [
      "/admin/connectors/defender-xdr/versions/2?against=prod",
      `${NB}/bronze-defender-xdr`,
      "?view=version&version=2&against=prod&connector=defender-xdr",
    ],
    [
      "/admin/connectors/defender-xdr/versions/2/evidence",
      `${NB}/bronze-defender-xdr`,
      "?view=evidence&version=2&connector=defender-xdr",
    ],
    [
      "/admin/connectors/defender-endpoint/actions/endpoint.isolate",
      `${NB}/act-defender-endpoint-endpoint-isolate`,
      "?view=action&connector=defender-endpoint&action=endpoint.isolate",
    ],
  ])("%s", async (from, pathname, search) => {
    const { router } = await land(from);
    await waitFor(() => expect(router.state.location.pathname).toBe(pathname));
    expect(router.state.location.href).toBe(`${pathname}${search}`);
  });

  it("keeps the old page's names on the notebook page (the e2e specs click them)", async () => {
    await land("/admin/flows/defender-xdr-normalise/versions/2");
    await within(main()).findByRole("heading", { level: 1, name: /version 2/ });
    expect(within(main()).getByText("Promotion checklist")).toBeTruthy();
    expect(within(main()).getByRole("region", { name: "Scenario tests" })).toBeTruthy();
  });

  it("asks nothing for an id that breaks its pattern, and keeps the old page", async () => {
    for (const path of [
      "/admin/flows/Not_A_Flow",
      "/admin/connectors/..%2Fsecrets",
      "/admin/connectors/defender-endpoint/actions/..%2Fsecrets",
    ]) {
      const since = requestedUrls.length;
      const { unmount, router } = await land(path);
      expect(await within(main()).findByRole("alert")).toBeTruthy();
      expect(legacyRequests(since)).toEqual([]);
      expect(router.state.location.pathname).not.toContain("/notebooks/");
      unmount();
    }
  });

  it("keeps the old page for a flow or connector without a notebook", async () => {
    const { router } = await land("/admin/connectors/cyberark");
    await waitFor(() => expect(router.state.location.pathname).toBe("/admin/connectors/cyberark"));
    await within(main()).findByRole("heading", { level: 1 });
  });

  it("never follows a mapping whose notebook id breaks the contract", async () => {
    serveMe(["platform_admin"], [], "admin2");
    server.use(
      http.get(apiUrl("/notebooks/legacy"), () =>
        json({ notebookId: "detection/../../evil", capability: "detection", kind: "silver" }),
      ),
    );
    const { router } = await renderApp("/admin/flows/defender-xdr", { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1 });
    expect(router.state.location.pathname).toBe("/admin/flows/defender-xdr");
  });

  it("builds the link from checked parts only", () => {
    expect(redirectHref({ flowId: "defender-xdr" }, "detection/silver-defender-xdr", 3)).toBe(
      `${NB}/silver-defender-xdr?version=3&flow=defender-xdr`,
    );
    expect(redirectHref({ flowId: "x" }, "payments/silver-x")).toBeUndefined();
    expect(redirectHref({ flowId: "x" }, "detection/Silver_X")).toBeUndefined();
    expect(
      redirectHref(
        { connectorId: "defender-xdr", search: { against: "javascript:alert(1)", from: "1e9" } },
        "detection/bronze-defender-xdr",
      ),
    ).toBe(`${NB}/bronze-defender-xdr?connector=defender-xdr`);
  });
});
