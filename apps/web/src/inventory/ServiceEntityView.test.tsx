import { screen, waitFor, within } from "@testing-library/react";
import { createRoute } from "@tanstack/react-router";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { entityViews } from "./entityViews";
import { InventoryEntityView, serviceIdFor } from "./ServiceEntityView";
import {
  fileServer,
  financeDetail,
  INCIDENT_ID,
  laptop,
  serveInventoryGraph,
  serveTicketServices,
  ticketServices,
} from "./test/fixtures";

function ServiceHost() {
  return (
    <>
      <InventoryEntityView
        entityId="service:aa-1107"
        kind="service"
        attributes={{}}
        headingLevel={2}
      />
    </>
  );
}

function InstanceHost() {
  return (
    <InventoryEntityView
      entityId="service_instance:at-1108"
      kind="service_instance"
      attributes={{ serviceId: "AA-1107", serviceInstanceId: "AT-1108", environment: "PROD" }}
      headingLevel={2}
    />
  );
}

/**
 * The drawer view for services and service instances on a test page (all states); the
 * describe below it tests the view in the real entity drawer, discovered through
 * src/inventory/entityViews.tsx.
 */
const routes: RouteFactory = (parent) => [
  createRoute({ getParentRoute: () => parent, path: "/view/service", component: ServiceHost }),
  createRoute({ getParentRoute: () => parent, path: "/view/instance", component: InstanceHost }),
];

const featureModules = { "../viewhost/routes.tsx": { routes } };

function serveService() {
  server.use(
    http.get(apiUrl("/inventory/services/AA-1107"), () => HttpResponse.json(financeDetail)),
  );
}

function fact(scope: HTMLElement, term: string): HTMLElement {
  return within(scope).getByText(term, { selector: "dt" }).nextElementSibling as HTMLElement;
}

describe("service drawer view", () => {
  it("shows owner, criticality, data classification, business unit and instances", async () => {
    serveService();
    await renderApp("/view/service", { featureModules });
    const section = await screen.findByRole("region", { name: "Service" });
    await within(section).findByRole("link", { name: "R. Huber" });

    expect(fact(section, "Service").textContent).toBe("AA-1107 Finance File Services");
    expect(
      within(fact(section, "Criticality")).getByRole("img", { name: "Criticality Tier 1" }),
    ).toBeTruthy();
    expect(fact(section, "Data classification").textContent).toBe("Confidential");
    expect(fact(section, "Business unit").textContent).toBe("Finance");
    const owner = within(fact(section, "Service owner")).getByRole("link", { name: "R. Huber" });
    expect(decodeURIComponent(owner.getAttribute("href") ?? "")).toContain("entity=user:rhuber");

    const instances = within(section).getByRole("region", { name: "Service instances" });
    const items = within(instances).getAllByRole("listitem");
    expect(items.map((item) => item.textContent)).toEqual([
      "TESTAT-1107 Finance File Services TEST",
      "PRODAT-1108 Finance File Services PROD",
    ]);
    expect(within(instances).getByRole("img", { name: "Environment TEST" })).toBeTruthy();
    expect(
      within(instances).getByRole("link", { name: "AT-1108 Finance File Services PROD" }),
    ).toBeTruthy();
  });

  it("shows an instance with its environment, its service and the hosts on it", async () => {
    serveService();
    server.use(
      http.get(apiUrl("/entities/service_instance:at-1108/neighbourhood"), () =>
        HttpResponse.json({
          root: "service_instance:at-1108",
          depth: 1,
          entities: [
            {
              id: "service_instance:at-1108",
              kind: "service_instance",
              displayName: "Finance File Services PROD",
              attributes: {},
              sources: ["servicenow-cmdb"],
            },
            {
              id: "device:fs-zh01",
              kind: "device",
              displayName: "FS-ZH01",
              attributes: {},
              sources: ["servicenow-cmdb"],
            },
            {
              id: "service:aa-1107",
              kind: "service",
              displayName: "Finance File Services",
              attributes: {},
              sources: ["servicenow-cmdb"],
            },
          ],
          edges: [
            { from: "device:fs-zh01", to: "service_instance:at-1108", kind: "runs_on" },
            { from: "service_instance:at-1108", to: "service:aa-1107", kind: "instance_of" },
          ],
        }),
      ),
    );
    await renderApp("/view/instance", { featureModules });
    const section = await screen.findByRole("region", { name: "Service instance" });
    await within(section).findByRole("link", { name: "R. Huber" });

    expect(
      within(fact(section, "Environment")).getByRole("img", { name: "Environment PROD" }),
    ).toBeTruthy();
    expect(fact(section, "Environment").textContent).toBe("PRODAT-1108");
    expect(
      within(fact(section, "Service")).getByRole("link", { name: "AA-1107 Finance File Services" }),
    ).toBeTruthy();
    const instances = within(section).getByRole("region", { name: "Service instances" });
    const thisInstanceMarkedNotLinked = instances.querySelector("[aria-current='true']");
    expect(thisInstanceMarkedNotLinked?.textContent).toContain("AT-1108");

    const hosts = await screen.findByRole("region", { name: "Hosts" });
    expect(await within(hosts).findByRole("link", { name: "FS-ZH01" })).toBeTruthy();
    expect(within(hosts).queryByRole("link", { name: "Finance File Services" })).toBeNull();
  });

  it("degrades to a message when the service cannot be loaded", async () => {
    server.use(
      http.get(apiUrl("/inventory/services/AA-1107"), () =>
        HttpResponse.json({ code: "internal", message: "down" }, { status: 503 }),
      ),
    );
    await renderApp("/view/service", { featureModules });
    const section = await screen.findByRole("region", { name: "Service" });
    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toContain("The service could not be loaded from the inventory.");
  });

  it("finds the service of an entity", () => {
    expect(serviceIdFor("service:aa-1042", "service", undefined)).toBe("AA-1042");
    expect(serviceIdFor("service_instance:at-1043", "service_instance", {})).toBeUndefined();
    expect(
      serviceIdFor("service_instance:at-1043", "service_instance", { serviceId: "AA-1042" }),
    ).toBe("AA-1042");
  });

  it("registers for both inventory kinds", () => {
    expect(entityViews.flatMap((view) => view.kinds)).toEqual(["service", "service_instance"]);
  });
});

describe("service view in the entity drawer", () => {
  function sectionNames(scope: HTMLElement): string[] {
    return [...scope.querySelectorAll("section[aria-labelledby]")].map(
      (section) =>
        document.getElementById(section.getAttribute("aria-labelledby") ?? "")?.textContent ?? "",
    );
  }

  it("shows the service view when a service opens in the overlay over a work item", async () => {
    serveInventoryGraph();
    await renderApp(`/tickets/${INCIDENT_ID}?entity=${encodeURIComponent("service:aa-1107")}`);
    const drawer = await screen.findByRole("complementary", { name: "Finance File Services" });
    expect(
      within(drawer).getByRole("heading", { level: 2, name: "Finance File Services" }),
    ).toBeTruthy();

    const view = await within(drawer).findByRole("region", { name: "Service" });
    expect(within(view).getByRole("heading", { level: 3, name: "Service" })).toBeTruthy();
    await within(view).findByRole("link", { name: "R. Huber" });
    expect(fact(view, "Business unit").textContent).toBe("Finance");
    expect(within(view).getByRole("heading", { level: 4, name: "Service instances" })).toBeTruthy();
    const names = sectionNames(drawer);
    expect(names.indexOf("Sources")).toBeLessThan(names.indexOf("Service"));
    expect(names.indexOf("Service")).toBeLessThan(names.indexOf("Fields"));
  });

  it("walks from the affected hosts panel to the service and on to its instance", async () => {
    serveInventoryGraph();
    serveTicketServices(ticketServices(INCIDENT_ID, [laptop, fileServer]));
    const { user, router } = await renderApp(`/tickets/${INCIDENT_ID}`);
    const panel = await screen.findByRole("region", { name: "Affected hosts" });
    await user.click(
      await within(panel).findByRole("link", { name: "AA-1107 Finance File Services" }),
    );
    const drawer = await screen.findByRole("complementary", { name: "Finance File Services" });
    const view = await within(drawer).findByRole("region", { name: "Service" });
    await user.click(
      await within(view).findByRole("link", { name: "AT-1108 Finance File Services PROD" }),
    );

    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        entity: "service_instance:at-1108",
        entityTrail: ["service:aa-1107"],
      }),
    );
    const instanceDrawer = await screen.findByRole("complementary", {
      name: "Finance File Services PROD",
    });
    const instance = await within(instanceDrawer).findByRole("region", {
      name: "Service instance",
    });
    await within(instance).findByRole("link", { name: "R. Huber" });
    expect(
      within(fact(instance, "Environment")).getByRole("img", { name: "Environment PROD" }),
    ).toBeTruthy();
    const hosts = within(instanceDrawer).getByRole("region", { name: "Hosts" });
    expect(await within(hosts).findByRole("link", { name: "FS-ZH01" })).toBeTruthy();
  });

  it("does not add the view to other kinds", async () => {
    serveInventoryGraph();
    await renderApp(`/tickets/${INCIDENT_ID}?entity=${encodeURIComponent("device:fs-zh01")}`);
    const drawer = await screen.findByRole("complementary", { name: "FS-ZH01" });
    await within(drawer).findByRole("region", { name: "Fields" });
    expect(within(drawer).queryByRole("region", { name: "Service" })).toBeNull();
  });
});
