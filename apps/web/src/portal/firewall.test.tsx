import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import {
  apiError,
  capture,
  dayFromToday,
  myRequest,
  serveMe,
  SERVER_TEXT,
  setValue,
} from "./test/helpers";

type User = Awaited<ReturnType<typeof renderApp>>["user"];

const CREATED = myRequest({
  ticketId: "FW-REQ-50150",
  type: "firewall_request",
  title: "Firewall request: Payments Hub TEST to vendor-maintenance (SSH)",
  state: "open",
});

function denyInventory() {
  server.use(
    http.get(apiUrl("/inventory/services"), () =>
      HttpResponse.json(apiError("forbidden"), { status: 403 }),
    ),
  );
}

/** The portal's picker catalog (listFirewallObjects) for the TEST environment. */
function serveFirewallObjects() {
  const catalog: Record<string, unknown[]> = {
    service_instance: [
      {
        id: "service_instance:at-1402",
        kind: "service_instance",
        name: "Vendor portal TEST",
        environment: "TEST",
        serviceId: "AA-1401",
      },
    ],
    zone: [
      { id: "zone:office-clients", kind: "zone", name: "Office-Clients" },
      { id: "zone:vendor-maintenance", kind: "zone", name: "Vendor-Maintenance" },
    ],
  };
  const asked: string[] = [];
  server.use(
    http.get(apiUrl("/portal/firewall-objects"), ({ request }) => {
      const params = new URL(request.url).searchParams;
      asked.push(`${params.get("environment")}/${params.get("kind")}`);
      return HttpResponse.json({ items: catalog[params.get("kind") ?? ""] ?? [] });
    }),
  );
  return asked;
}

async function next(user: User) {
  await user.click(screen.getByRole("button", { name: "Continue" }));
}

function fieldset(name: string): HTMLElement {
  return screen.getByRole("group", { name });
}

async function fillAsEmployee(user: User, until: string) {
  await user.click(await screen.findByRole("radio", { name: "TEST" }));
  await user.selectOptions(screen.getByLabelText("Service (port and protocol)"), "ssh");
  await next(user);
  await screen.findByRole("group", { name: "Source" });
  await user.click(within(fieldset("Source")).getByRole("radio", { name: "Service instance" }));
  const source = within(fieldset("Source"));
  await source.findByRole("option", { name: "Vendor portal TEST" });
  await user.selectOptions(source.getByLabelText("Instance in the chosen environment"), "AT-1402");
  await user.click(within(fieldset("Destination")).getByRole("radio", { name: "Zone" }));
  const destination = within(fieldset("Destination"));
  await destination.findByRole("option", { name: "Vendor-Maintenance" });
  await user.selectOptions(destination.getByLabelText("Zone name"), "vendor-maintenance");
  await next(user);
  await user.click(await screen.findByRole("radio", { name: /Temporary/ }));
  setValue("Expires at the end of", until);
  await next(user);
  await user.type(
    await screen.findByLabelText("Justification"),
    "Vendor maintenance window for the Vendor portal TEST upgrade.",
  );
  await next(user);
  await screen.findByRole("heading", { level: 2, name: "Step 5 of 5: Review and send" });
}

describe("request a firewall rule", { timeout: 30_000 }, () => {
  it("lets an employee request a temporary rule from the portal's catalog", async () => {
    serveMe();
    denyInventory();
    const catalogAskedFor = serveFirewallObjects();
    const bodies = capture("/portal/firewall-requests", 201, CREATED);
    const { user } = await renderApp("/portal/firewall");
    const until = dayFromToday(7);
    await fillAsEmployee(user, until);
    const main = within(screen.getByRole("main"));
    expect(main.getByText("SSH (22/TCP)")).toBeTruthy();
    expect(main.getByText("Service instance: Vendor portal TEST")).toBeTruthy();
    expect(main.getByText("Zone: Vendor-Maintenance")).toBeTruthy();
    expect(new Set(catalogAskedFor)).toEqual(new Set(["TEST/service_instance", "TEST/zone"]));
    await user.click(main.getByRole("button", { name: "Send the firewall request" }));
    await screen.findByRole("heading", { level: 1, name: "Your firewall request has been sent" });
    expect(screen.getByRole("link", { name: "FW-REQ-50150" })).toBeTruthy();
    expect(bodies).toEqual([
      {
        sourceId: "service_instance:at-1402",
        destinationId: "zone:vendor-maintenance",
        service: "ssh",
        environment: "TEST",
        temporaryUntil: new Date(`${until}T23:59:59`).toISOString(),
        justification: "Vendor maintenance window for the Vendor portal TEST upgrade.",
      },
    ]);
  });

  it("offers inventory pickers to staff who may read the inventory", async () => {
    serveMe({ id: "mfrei", displayName: "M. Frei", roles: ["analyst_l2", "employee"] });
    server.use(
      http.get(apiUrl("/inventory/services/AA-1042"), () =>
        HttpResponse.json({
          service: {
            id: "AA-1042",
            entityId: "service:aa-1042",
            name: "Client Workplace",
            criticality: "tier2",
            dataClassification: "internal",
            ownerId: "nammann",
            businessUnit: "IT Workplace Services",
          },
          owner: { id: "nammann", displayName: "Nadia Ammann" },
          instances: [
            {
              id: "AT-1043",
              entityId: "service_instance:at-1043",
              serviceId: "AA-1042",
              environment: "PROD",
              name: "Client Workplace PROD",
            },
            {
              id: "AT-1044",
              entityId: "service_instance:at-1044",
              serviceId: "AA-1042",
              environment: "TEST",
              name: "Client Workplace TEST",
            },
          ],
        }),
      ),
    );
    const bodies = capture("/portal/firewall-requests", 201, CREATED);
    const { user } = await renderApp("/portal/firewall");
    await user.click(await screen.findByRole("radio", { name: "PROD (production)" }));
    await user.selectOptions(screen.getByLabelText("Service (port and protocol)"), "https");
    await next(user);
    await screen.findByRole("group", { name: "Source" });
    await user.click(within(fieldset("Source")).getByRole("radio", { name: "Service instance" }));
    const source = within(fieldset("Source"));
    await user.selectOptions(await source.findByLabelText("Service"), "AA-1042");
    const instance = source.getByLabelText("Instance in the chosen environment");
    await source.findByRole("option", { name: "Client Workplace PROD (AT-1043)" });
    const instanceOfAnotherEnvironment = /AT-1044/;
    expect(source.queryByRole("option", { name: instanceOfAnotherEnvironment })).toBeNull();
    await user.selectOptions(instance, "AT-1043");
    await user.click(within(fieldset("Destination")).getByRole("radio", { name: "Host" }));
    await user.type(screen.getByLabelText("Host name"), "FS-ZH01");
    await next(user);
    await user.click(await screen.findByRole("radio", { name: /Permanent/ }));
    await next(user);
    await user.type(await screen.findByLabelText("Justification"), "Month-end reports.");
    await next(user);
    expect(await screen.findByText("Service instance: Client Workplace PROD")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Send the firewall request" }));
    await screen.findByRole("heading", { level: 1, name: "Your firewall request has been sent" });
    expect(bodies).toEqual([
      {
        sourceId: "service_instance:at-1043",
        destinationId: "device:fs-zh01",
        service: "https",
        environment: "PROD",
        justification: "Month-end reports.",
      },
    ]);
  });

  it("checks objects and the expiry in the browser", async () => {
    serveMe();
    denyInventory();
    serveFirewallObjects();
    const { user } = await renderApp("/portal/firewall");
    await user.click(await screen.findByRole("radio", { name: "DEV (development)" }));
    await user.selectOptions(screen.getByLabelText("Service (port and protocol)"), "rdp");
    await next(user);
    await screen.findByRole("group", { name: "Source" });
    await next(user);
    const summary = await screen.findByRole("alert");
    expect(summary.textContent).toContain("Please correct 2 entries");
    await user.click(within(fieldset("Source")).getByRole("radio", { name: "Host" }));
    await user.type(screen.getByLabelText("Host name"), "fs zh01!");
    await user.click(within(fieldset("Destination")).getByRole("radio", { name: "Zone" }));
    await next(user);
    const again = await screen.findByRole("alert");
    expect(again.textContent).toContain("Please correct 2 entries");
    expect(screen.getByLabelText("Host name").getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByLabelText("Zone name").getAttribute("aria-invalid")).toBe("true");
  });

  it("maps not_in_inventory to the fields the server names, never its text", async () => {
    serveMe();
    denyInventory();
    serveFirewallObjects();
    capture(
      "/portal/firewall-requests",
      422,
      apiError("validation_failed", {
        field: "sourceId",
        fields: ["sourceId", "destinationId"],
        reason: "not_in_inventory",
      }),
    );
    const { user } = await renderApp("/portal/firewall");
    await fillAsEmployee(user, dayFromToday(3));
    await user.click(screen.getByRole("button", { name: "Send the firewall request" }));
    await within(screen.getByRole("main")).findByRole("heading", {
      level: 2,
      name: "Step 2 of 5: Source and destination",
    });
    const summary = await screen.findByRole("alert");
    expect(summary.textContent).toContain("Please correct 2 entries");
    expect(summary.textContent).toContain("Source: This object was not found in the inventory");
    expect(summary.textContent).toContain(
      "Destination: This object was not found in the inventory",
    );
    expect(screen.getByLabelText("Zone name").getAttribute("aria-invalid")).toBe("true");
    expect(document.body.textContent).not.toContain(SERVER_TEXT);
  });
});
