import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { createTranslator, appCatalogs } from "../i18n";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { fieldLabel } from "./FieldValue";
import type { Entity } from "./queries";
import { serveGraph, STEINER } from "./test/graph";

const RULE = "firewall_rule:fw-zh-01-89";

/**
 * Readable entity fields: catalog labels instead of camelCase keys, Zurich times, locale
 * numbers, links with display names instead of ids and logins, nested objects as lists.
 */
const ENTITY: Entity = {
  id: RULE,
  kind: "firewall_rule",
  displayName: "Rule #89 Office-Clients to Proxy",
  attributes: {
    hits90d: 18233,
    lastHit: "2026-10-27T07:31:30Z",
    sourceZoneId: "zone:office-clients",
    dataOwnerId: "msteiner",
    requestTicketId: "FW-REQ-31402",
    services: ["SMB", "HTTPS"],
    policy: {
      policyId: 89,
      enabled: true,
      sourceAddresses: [{ name: "Office-Clients-Net", network: "192.0.2.0/24" }],
    },
    customFieldName: "x",
  },
  sources: ["fortigate"],
};

function serveRule() {
  serveGraph();
  server.use(
    http.get(apiUrl("/entities/:entityId"), ({ params }) =>
      decodeURIComponent(String(params.entityId)) === RULE ? HttpResponse.json(ENTITY) : undefined,
    ),
    http.get(apiUrl("/entities/:entityId/provenance"), () =>
      HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 }),
    ),
  );
}

function row(fields: HTMLElement, label: string): HTMLElement {
  const term = within(fields)
    .getAllByText(label)
    .find((element) => element.tagName === "DT");
  const value = term?.nextElementSibling;
  if (!(value instanceof HTMLElement)) throw new Error(`no field ${label}`);
  return value;
}

describe("entity fields", () => {
  it("label known keys from the catalog and humanise the rest", () => {
    const t = createTranslator(appCatalogs(), "en", { strict: true });
    expect(fieldLabel(t, "hits90d")).toBe("Hits (90 days)");
    expect(fieldLabel(t, "sAMAccountName")).toBe("Account name");
    expect(fieldLabel(t, "customFieldName")).toBe("Custom field name");
  });

  it("render times, numbers, links and nested objects readably", async () => {
    serveRule();
    await renderApp(`/entities/${encodeURIComponent(RULE)}`);
    const main = screen.getByRole("main");
    const fields = await within(main).findByRole("region", { name: "Fields" });
    expect(row(fields, "Hits (90 days)").textContent).toBe("18,233");
    const lastHit = row(fields, "Last hit");
    const utc0731InZurichWinterTime = "Oct 27, 2026, 8:31 AM";
    expect(lastHit.textContent).toBe(utc0731InZurichWinterTime);
    expect(lastHit.querySelector("time")?.getAttribute("dateTime")).toBe("2026-10-27T07:31:30Z");
    expect(
      await within(row(fields, "Source zone")).findByRole("link", { name: "Office-Clients" }),
    ).toBeTruthy();
    const ownerLoginAsDisplayName = await within(row(fields, "Data owner")).findByRole("link", {
      name: "M. Steiner",
    });
    expect(ownerLoginAsDisplayName.getAttribute("data-entity-id")).toBe(STEINER);
    expect(within(row(fields, "Request")).getByRole("link", { name: "FW-REQ-31402" })).toBeTruthy();
    expect(row(fields, "Services").textContent).toBe("SMBHTTPS");
    const policy = row(fields, "Policy");
    expect(within(policy).getByText("Policy number").nextElementSibling?.textContent).toBe("89");
    expect(within(policy).getByText("Enabled").nextElementSibling?.textContent).toBe("Yes");
    expect(policy.textContent).toContain("Office-Clients-Net (192.0.2.0/24)");
    expect(policy.textContent).not.toContain("{");
    expect(within(fields).getByText("Custom field name")).toBeTruthy();
  });
});
