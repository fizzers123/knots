import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe, serveTicket } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The CTI source of an advisory (AN-036, ADR 0030 CT5; AN-033's `source`): instance,
 * collection, report and producer; nothing for an advisory raised otherwise; the
 * applicability message stays as the API returns it.
 */
const ADVISORY = {
  id: "SEC-ADV-50201",
  type: "threat_advisory",
  title: "7-Zip Mark-of-the-Web bypass used in phishing ZIPs",
  state: "assessing",
  priority: "high",
};
const REPORT = "report--5c7e9a1b-3d5f-4b7d-8f1a-2c4e6a8b0d32";
const PRODUCER = "identity--9e1b3d5f-7a9c-4e1b-8d3f-5a7c9e1b3d54";
const SOURCE = {
  kind: "cti",
  connectorId: "taxii-cti",
  instanceId: "cti-mock",
  collectionId: "ebc76be2-9180-5b2d-810d-269de39a3b17",
  collectionTitle: null,
  stixId: REPORT,
  version: "2026-10-27T08:15:00Z",
  producerId: PRODUCER,
  producerName: "Example National CERT (fictional)",
};
const MESSAGE = "The report names software that was not read: no product was checked.";

function serveApplicability(source: Record<string, unknown> | undefined) {
  server.use(
    http.get(apiUrl(`/advisories/${ADVISORY.id}/applicability`), () =>
      HttpResponse.json({
        ticketId: ADVISORY.id,
        status: "unknown",
        checkedAt: "2026-10-28T09:30:00Z",
        criteria: ["CVE-2025-0411"],
        matchedServiceIds: [],
        matchedHostIds: [],
        message: MESSAGE,
        ...(source === undefined ? {} : { source }),
      }),
    ),
  );
}

async function open(source: Record<string, unknown> | undefined) {
  serveMe(["analyst_l2"]);
  serveTicket(ADVISORY);
  serveApplicability(source);
  await renderApp(`/tickets/${ADVISORY.id}`);
  return screen.findByRole("region", { name: "Applicability" });
}

describe("the CTI source of an advisory", () => {
  it("shows the producer, instance, collection, report and version", async () => {
    await open(SOURCE);
    const panel = await screen.findByRole("region", { name: "CTI source" });
    expect(within(panel).getByText("Example National CERT (fictional)")).toBeTruthy();
    expect(within(panel).getByText("cti-mock")).toBeTruthy();
    expect(within(panel).getByText(SOURCE.collectionId)).toBeTruthy();
    expect(within(panel).getByText(REPORT)).toBeTruthy();
    expect(within(panel).getByText(/Oct 27, 2026/)).toBeTruthy();
  });

  it("keeps the applicability message as the API returns it", async () => {
    const applicability = await open(SOURCE);
    expect(await within(applicability).findByText(MESSAGE)).toBeTruthy();
    expect(within(applicability).getByText("CVE-2025-0411")).toBeTruthy();
  });

  it("says when the producer's name is not shown to the reader", async () => {
    await open({ ...SOURCE, producerName: null });
    const panel = await screen.findByRole("region", { name: "CTI source" });
    expect(within(panel).getByText("Not shown to you")).toBeTruthy();
  });

  it("shows nothing for an advisory raised otherwise", async () => {
    const applicability = await open(undefined);
    await within(applicability).findByText(MESSAGE);
    expect(screen.queryByRole("region", { name: "CTI source" })).toBeNull();
  });
});
