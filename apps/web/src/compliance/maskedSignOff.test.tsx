import { createRoute } from "@tanstack/react-router";
import { screen, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { RouteFactory } from "../shell/registry";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { ReportingCard } from "./index";
import type { Obligation } from "./queries";
import { formatDateTime } from "./time";

/**
 * AN-110: where the breach masks its dates for the reader, the dispensation's sign-off time
 * is withheld and named in `maskedFields`. The deadlines page, Home's reporting clocks and
 * the reporting card then show the CID placeholder in its place, decided from
 * `maskedFields` only; the decision, its ground, the DPO and the revision stay.
 */
const NOW = "2026-10-30T05:00:00Z";
const SIGNED = "2026-10-27T10:23:31Z";
const TICKET = "SEC-INC-48213";
const PLACEHOLDER = "Client data masked";

const SIGNED_OFF = {
  subjectInformation: "no",
  revision: 2,
  decidedBy: "dpo-ch-2",
  decidedAt: SIGNED,
};
const WITHHELD = { ...SIGNED_OFF, decidedAt: null };

function overviewRow(ticketId: string, masked: boolean) {
  return {
    ticketId,
    regimeId: "fadp-art24",
    ruleId: "subjects",
    dueAt: "2026-10-31T12:00:00Z",
    kind: "target",
    notRequired: masked ? WITHHELD : SIGNED_OFF,
    maskedFields: masked ? ["notRequired.decidedAt"] : [],
  };
}

const DEADLINES = [overviewRow("SEC-PDB-48301", true), overviewRow("SEC-PDB-48302", false)];

const hostRoutes: RouteFactory = (parent) => [
  createRoute({
    getParentRoute: () => parent,
    path: "/card-host/$ticketId",
    component: function Host() {
      return <ReportingCard ticketId={TICKET} />;
    },
  }),
];

function obligation(masked: boolean): Obligation {
  const found = structuredClone(
    operations.listReportingObligations?.response as Obligation[],
  )[0] as Obligation;
  const [first] = found.deadlines ?? [];
  return {
    ...found,
    deadlines: [
      ...(first === undefined ? [] : [first]),
      {
        ruleId: "full",
        dueAt: "2026-10-31T07:42:00Z",
        metAt: null,
        notRequired: masked ? WITHHELD : SIGNED_OFF,
      },
    ],
    maskedFields: masked ? ["deadlines.notRequired.decidedAt"] : [],
  } as Obligation;
}

async function renderCard(masked: boolean) {
  server.use(
    http.get(apiUrl("/tickets/:ticketId/reporting"), () =>
      HttpResponse.json([obligation(masked)] as JsonBodyType),
    ),
  );
  await renderApp(`/card-host/${TICKET}`, {
    featureModules: { "../cardhost/routes.tsx": { routes: hostRoutes } },
  });
  const card = await screen.findByRole("region", { name: "Reporting duty" });
  await within(card).findByRole("heading", { name: "FINMA Guidance 05/2020 cyber attack report" });
  const notRequired = await within(card).findByTestId("not-required");
  return notRequired;
}

const signedText = () => formatDateTime(SIGNED, "en");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  vi.setSystemTime(new Date(NOW));
  server.use(http.get(apiUrl("/reporting/deadlines"), () => HttpResponse.json(DEADLINES)));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("a withheld sign-off time", () => {
  it("is the placeholder on the deadlines page; an unmasked row keeps its time", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    const masked = within(table).getByRole("row", { name: /SEC-PDB-48301/ });
    const shown = within(table).getByRole("row", { name: /SEC-PDB-48302/ });
    expect(masked.textContent).toContain("Not required");
    expect(masked.textContent).toContain("(revision 2)");
    expect(masked.textContent).toContain(PLACEHOLDER);
    const maskedDispensation = within(masked).getByTestId("not-required");
    expect(maskedDispensation.querySelector("time")).toBeNull();
    expect(maskedDispensation.querySelector('[data-cid-masked="true"]')).not.toBeNull();
    expect(shown.textContent).not.toContain(PLACEHOLDER);
    expect(shown.textContent).toContain(signedText());
    expect(
      within(shown).getByTestId("not-required").querySelector("time")?.getAttribute("dateTime"),
    ).toBe(SIGNED);
  });

  it("is the placeholder in Home's reporting clocks", async () => {
    await renderApp("/");
    const region = await screen.findByRole("region", { name: "Reporting clocks" });
    const list = await within(region).findByRole("list", {
      name: "Reporting deadlines, the next first",
    });
    const items = within(list).getAllByRole("listitem");
    const masked = items.find((i) => i.textContent?.includes("SEC-PDB-48301"));
    const shown = items.find((i) => i.textContent?.includes("SEC-PDB-48302"));
    expect(masked?.textContent).toContain(PLACEHOLDER);
    expect(shown?.textContent).not.toContain(PLACEHOLDER);
  });

  it("is the placeholder on the reporting card where the obligation names it", async () => {
    const notRequired = await renderCard(true);
    expect(notRequired.textContent).toContain(PLACEHOLDER);
    expect(notRequired.querySelector("time")).toBeNull();
  });

  it("is shown on the reporting card where the obligation names nothing", async () => {
    const notRequired = await renderCard(false);
    expect(notRequired.textContent).not.toContain(PLACEHOLDER);
    expect(notRequired.querySelector("time")?.getAttribute("dateTime")).toBe(SIGNED);
  });
});
