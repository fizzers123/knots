import { screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { defenderFlow, FLOW_ID, serveFlows } from "../flows/test/fixtures";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { linkableConnectorId } from "./links";
import {
  connectorRequests,
  JUSTIFICATION,
  MDE,
  SCRIPT_TEST_TEXT,
  SCRIPT_TEXT,
  serveConnectors,
  XDR,
} from "./test/fixtures";

const main = () => screen.getByRole("main");

async function open(path: string, roles: string[], id = "admin2") {
  serveMe(roles, [], id);
  serveConnectors({ caller: id });
  return renderApp(path, { entityDrawer: false });
}

describe("the action page", { timeout: 20_000 }, () => {
  it("shows the kind's contract, the script with its test, the users and run counts", async () => {
    await open(`/admin/connectors/${MDE}/actions/endpoint.isolate`, ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: /endpoint.isolate/ });
    const contract = await within(main()).findByRole("region", { name: "The kind's contract" });
    expect(contract.textContent).toContain("High");
    expect(contract.textContent).toContain("5 targets per run");
    expect(contract.textContent).toContain('"deviceIds"');
    const implementation = within(main()).getByRole("region", {
      name: "The implementation in PROD",
    });
    expect(implementation.textContent).toContain("Sandboxed script");
    expect(implementation.textContent).toContain("100% of the lines");
    await waitFor(() => expect(implementation.textContent).toContain(SCRIPT_TEXT.trim()));
    expect(implementation.textContent).toContain(SCRIPT_TEST_TEXT.trim());
    const definitionFileOnly = "schemaVersion: 1";
    expect(implementation.textContent).not.toContain(definitionFileOnly);
    const usage = within(main()).getByRole("region", { name: "Who uses it" });
    expect(usage.textContent).toContain("credential-stealer-response");
    expect(usage.textContent).toContain("Succeeded: 4, Rejected: 1");
    expect(usage.textContent).toContain("1.8 s");
  });

  it("refuses an action id that breaks the pattern without asking", async () => {
    const since = requestedUrls.length;
    await open(`/admin/connectors/${MDE}/actions/..%2Fsecrets`, ["platform_admin"]);
    expect((await within(main()).findByRole("alert")).textContent).toBe("Not found.");
    expect(connectorRequests(since).filter((url) => url.includes("/actions/"))).toEqual([]);
  });
});

describe("the evidence bundle", { timeout: 20_000 }, () => {
  it("internal audit reads it, with the justification and every part", async () => {
    await open(`/admin/connectors/${XDR}/versions/2/evidence`, ["auditor"], "auditor1");
    await within(main()).findByRole("heading", {
      level: 1,
      name: /Evidence of defender-xdr version 2/,
    });
    expect(within(main()).getByText(/recorded in the audit trail/)).toBeTruthy();
    const version = await within(main()).findByRole("region", { name: "The version" });
    expect(version.querySelector('[data-fact="justification"]')?.textContent).toBe(JUSTIFICATION);
    expect(within(main()).getByRole("region", { name: "Changes" }).textContent).toContain("Wider");
    expect(within(main()).getByRole("button", { name: "Download as JSON" })).toBeTruthy();
  });

  it("is not for the SOC lead, and is never asked for them", async () => {
    const since = requestedUrls.length;
    await open(`/admin/connectors/${XDR}/versions/2/evidence`, ["soc_lead"], "pfrei");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "internal audit and platform admins",
    );
    expect(connectorRequests(since).some((url) => url.endsWith("/evidence"))).toBe(false);
  });
});

describe("the flow page names its input connector", { timeout: 20_000 }, () => {
  it("links defender-xdr with GET …/alerts_v2 and next-link paging", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows();
    serveConnectors();
    await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
    const line = await waitFor(() => {
      const found = main().querySelector(`[data-flow-input="${XDR}"]`);
      if (found === null || !(found.textContent ?? "").includes("alerts_v2"))
        throw new Error("not yet");
      return found as HTMLElement;
    });
    expect(line.textContent).toBe(
      "Input: connector defender-xdr v1, GET …/alerts_v2, Next-link paging (keeps since, until, skip, top)",
    );
    expect(within(line).getByRole("link").getAttribute("href")).toBe(`/admin/connectors/${XDR}`);
  });

  it("asks nothing for a source id that is not a connector id", async () => {
    serveMe(["platform_admin"], [], "admin2");
    serveFlows();
    serveConnectors();
    server.use(
      http.get(apiUrl(`/flows/${FLOW_ID}`), () =>
        HttpResponse.json(defenderFlow({ sourceId: null }) as JsonBodyType),
      ),
    );
    const since = requestedUrls.length;
    await renderApp(`/admin/flows/${FLOW_ID}`, { entityDrawer: false });
    await within(main()).findByRole("heading", { level: 1 });
    expect(main().querySelector("[data-flow-input]")).toBeNull();
    expect(connectorRequests(since)).toEqual([]);
  });
});

describe("Open connector in the topology panel (GP-013 roles)", { timeout: 20_000 }, () => {
  const topology = operations["getTopology"]?.response as Record<string, unknown>;

  async function panel(roles: string[]) {
    serveMe(roles, [], "admin2");
    server.use(http.get(apiUrl("/topology"), () => HttpResponse.json(topology as JsonBodyType)));
    const rendered = await renderApp("/admin/topology", { entityDrawer: false });
    const star = await within(main()).findByRole("group", { name: /The live star/ });
    const node = await within(star).findByRole("button", { name: /^defender-xdr,/ });
    await rendered.user.click(node);
    return within(main()).findByRole("region", { name: "Microsoft Defender XDR" });
  }

  it.each([["platform_admin"], ["soc_lead"]])(
    "%s gets the link, named with the id",
    async (role) => {
      const region = await panel([role]);
      const link = within(region).getByRole("link", { name: `Open connector ${XDR}` });
      expect(link.getAttribute("href")).toBe(`/admin/connectors/${XDR}`);
      expect(link.className).toMatch(/button/);
    },
  );

  it("is not offered to auditors, as Open flow", async () => {
    const region = await panel(["auditor"]);
    expect(within(region).queryByRole("link", { name: /Open connector/ })).toBeNull();
  });

  it("links only well-formed connector ids, and only for the same roles", () => {
    expect(linkableConnectorId(["platform_admin"], XDR)).toBe(XDR);
    expect(linkableConnectorId(["soc_lead"], "fortigate")).toBe("fortigate");
    for (const bad of ["", "x", "Defender-XDR", "../secrets", "a/b", "1x", "a b", "a?x=1"]) {
      expect(linkableConnectorId(["platform_admin"], bad), bad).toBeUndefined();
    }
    for (const role of ["auditor", "analyst_l1", "analyst_l2", "incident_responder", "approver"]) {
      expect(linkableConnectorId([role], XDR), role).toBeUndefined();
    }
  });
});
