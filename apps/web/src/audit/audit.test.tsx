import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { detailRows, formatAuditTime, isMaskedKey, MASK, zurichDayStartIso } from "./format";
import { filtersOf, validateAuditSearch } from "./search";

/**
 * The auditor's audit trail against MSW: the work item's "Audit trail" (auditors only),
 * the /audit page with the chain status, filters in the URL, paging and the export of the
 * shown segment, client data kept masked, and nothing asked for other roles.
 */
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

/** The resource is the fifth cell of a record row, as the e2e reads it. */
const RESOURCE_CELL = 4;
const DETAILS_CELL = 6;

function record(seq: number, fields: Record<string, unknown> = {}) {
  return {
    seq,
    at: "2026-10-27T08:05:00Z",
    actorId: "rkeller",
    action: "ticket.transitioned",
    resource: "ticket:SEC-INC-48213",
    outcome: "success",
    sourceIp: "198.51.100.9",
    details: { toState: "contained" },
    prevHash: HASH_A,
    hash: HASH_B,
    ...fields,
  };
}

/** Answers `GET /audit/records` with `pages` (cursor = next page index) and records the params. */
function serveRecords(pages: Record<string, unknown>[][]) {
  const params: URLSearchParams[] = [];
  server.use(
    http.get(apiUrl("/audit/records"), ({ request }) => {
      const query = new URL(request.url).searchParams;
      params.push(query);
      const index = Number(query.get("cursor") ?? "0") === 0 ? 0 : 1;
      const page = pages[index] ?? [];
      return HttpResponse.json({
        items: page,
        nextCursor: index + 1 < pages.length ? "1100" : null,
      });
    }),
  );
  return params;
}

function auditRequests(since: number): string[] {
  return requestedUrls.slice(since).filter((url) => url.includes("/api/v1/audit/"));
}

const main = () => screen.getByRole("main");

describe("format", () => {
  it("shows Zurich time to the second with the zone", () => {
    expect(formatAuditTime("2026-10-27T08:05:00Z", "en")).toBe("Oct 27, 2026, 09:05:00 GMT+1");
    expect(formatAuditTime("2026-07-01T08:05:00Z", "en")).toBe("Jul 1, 2026, 10:05:00 GMT+2");
  });

  it("turns Zurich days into instants, in winter and summer", () => {
    expect(zurichDayStartIso("2026-10-27")).toBe("2026-10-26T23:00:00.000Z");
    expect(zurichDayStartIso("2026-07-01")).toBe("2026-06-30T22:00:00.000Z");
    expect(zurichDayStartIso("2026-10-27", 1)).toBe("2026-10-27T23:00:00.000Z");
    expect(zurichDayStartIso("27.10.2026")).toBeUndefined();
  });

  it("masks client data and secrets, but not ordinary keys", () => {
    for (const key of ["cid", "cidFields", "clientCid", "descriptionMd", "apiToken", "iban"]) {
      expect(isMaskedKey(key), key).toBe(true);
    }
    for (const key of ["incidentId", "decidedAt", "toState", "ticketId"]) {
      expect(isMaskedKey(key), key).toBe(false);
    }
    expect(
      detailRows({
        toState: "contained",
        cid: "C-123456",
        account: "CH93 0076 2011 6238 5295 7",
        nested: { ahv: "756.1234.5678.97", group: "soc-l2", cidValue: "x" },
        droppedKeys: 2,
      }),
    ).toEqual([
      { key: "toState", value: "contained", masked: false },
      { key: "cid", value: MASK, masked: true },
      { key: "account", value: MASK, masked: true },
      {
        key: "nested",
        value: `{"ahv":"${MASK}","group":"soc-l2","cidValue":"${MASK}"}`,
        masked: false,
      },
      { key: "droppedKeys", value: "2", masked: false },
    ]);
  });

  it("reads filters from the URL and turns them into API filters", () => {
    const search = validateAuditSearch({
      actor: " rkeller ",
      resource: "ticket:*",
      outcome: "denied",
      from: "2026-10-27",
      to: "2026-10-27",
      entity: "device:laptop-zh-0412",
      action: "",
    });
    expect(search).toEqual({
      actor: "rkeller",
      resource: "ticket:*",
      outcome: "denied",
      from: "2026-10-27",
      to: "2026-10-27",
      entity: "device:laptop-zh-0412",
    });
    expect(filtersOf(search)).toEqual({
      actorId: "rkeller",
      resourcePrefix: "ticket:",
      outcome: "denied",
      since: "2026-10-26T23:00:00.000Z",
      until: "2026-10-27T23:00:00.000Z",
    });
    expect(validateAuditSearch({ outcome: "maybe", from: "yesterday" })).toEqual({});
  });
});

describe("audit trail on a work item", { timeout: 20_000 }, () => {
  it("shows an auditor the work item's records, newest first, with names", async () => {
    serveMe(["auditor"], [], "iaudit");
    const params = serveRecords([
      [
        record(1201, {
          action: "comment.created",
          details: { commentId: "c-1", textMd: "x", cid: "C-1" },
          actorId: "unknown7",
        }),
        record(1200),
      ],
    ]);
    await renderApp("/tickets/SEC-INC-48213", { entityDrawer: false });
    const section = await screen.findByRole("region", { name: "Audit trail" });
    const table = await within(section).findByRole("table", {
      name: "Audit records of SEC-INC-48213, newest first",
    });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    const last = within(rows[1] as HTMLElement);
    await waitFor(() => expect(last.getByText("R. Keller (rkeller)")).toBeTruthy());
    expect(last.getByText("Oct 27, 2026, 09:05:00 GMT+1")).toBeTruthy();
    expect(last.getByText("ticket.transitioned")).toBeTruthy();
    expect(last.getByText("Success")).toBeTruthy();
    expect(last.getByText("contained")).toBeTruthy();
    expect(last.getByText("198.51.100.9")).toBeTruthy();
    const unknownActorWithMaskedData = rows[0] as HTMLElement;
    expect(within(unknownActorWithMaskedData).getByText("unknown7")).toBeTruthy();
    expect(unknownActorWithMaskedData.textContent).not.toMatch(/C-1\b/);
    expect(unknownActorWithMaskedData.textContent).toMatch(/textMd•••/);
    expect(params[0]?.get("resource")).toBe("ticket:SEC-INC-48213");
    expect(params[0]?.get("limit")).toBe("20");
    const open = within(section).getByRole("link", {
      name: "Open SEC-INC-48213 in the audit trail",
    });
    expect(open.getAttribute("href")).toBe("/audit?resource=ticket%3ASEC-INC-48213");
  });

  it.each([["analyst_l2"], ["approver"], ["incident_responder"]])(
    "is not shown to %s, and the audit log is never asked",
    async (role) => {
      serveMe([role]);
      const before = requestedUrls.length;
      await renderApp("/tickets/SEC-INC-48213", { entityDrawer: false });
      await screen.findByRole("heading", { level: 2, name: "Activity" });
      expect(screen.queryByRole("region", { name: "Audit trail" })).toBeNull();
      expect(auditRequests(before)).toEqual([]);
    },
  );

  it("degrades to an error in its own section", async () => {
    serveMe(["auditor"], [], "iaudit");
    server.use(
      http.get(apiUrl("/audit/records"), () =>
        HttpResponse.json({ code: "unavailable", message: "Server internal 9x" }, { status: 503 }),
      ),
    );
    await renderApp("/tickets/SEC-INC-48213", { entityDrawer: false });
    const section = await screen.findByRole("region", { name: "Audit trail" });
    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toMatch(/could not be loaded/);
    expect(alert.textContent).not.toMatch(/Server internal/);
    expect(screen.getByRole("heading", { level: 2, name: "Activity" })).toBeTruthy();
  });
});

describe("/audit page", { timeout: 20_000 }, () => {
  it("shows the intact chain, the records and the export of the shown segment", async () => {
    serveMe(["auditor"], [], "iaudit");
    serveRecords([[record(1201, { resource: "access_session:7" }), record(1200)]]);
    await renderApp("/audit", { entityDrawer: false });
    expect(await within(main()).findByText("Intact")).toBeTruthy();
    expect(within(main()).getByText("1,200 records checked, up to record #1200.")).toBeTruthy();
    const table = await within(main()).findByRole("table", {
      name: "Audit records, newest first. Times in Zurich time.",
    });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    const workItemResource = within(table).getByRole("link", { name: "ticket:SEC-INC-48213" });
    expect(workItemResource.getAttribute("href")).toBe("/tickets/SEC-INC-48213");
    const otherResourceAsText = within(table).queryByRole("link", { name: "access_session:7" });
    expect(otherResourceAsText).toBeNull();
    const exports = within(main()).getByRole("group", { name: "Export records #1200 to #1201" });
    expect(
      within(exports).getByRole("link", { name: "Download as JSON lines" }).getAttribute("href"),
    ).toBe("/api/v1/audit/export?format=jsonl&fromSeq=1200&toSeq=1201");
    expect(
      within(exports).getByRole("link", { name: "Download as syslog" }).getAttribute("href"),
    ).toBe("/api/v1/audit/export?format=syslog&fromSeq=1200&toSeq=1201");
  });

  it("is a page header and windows: Hash chain, Filter and Records (read only)", async () => {
    serveMe(["auditor"], [], "iaudit");
    serveRecords([[record(1200)]]);
    await renderApp("/audit", { entityDrawer: false });
    const crumbs = within(main()).getByRole("navigation", { name: "Breadcrumb" });
    expect(crumbs.textContent).toBe("ComplianceAudit trail");
    expect(within(main()).getByRole("heading", { level: 1, name: "Audit trail" })).toBeTruthy();
    const chain = within(main()).getByRole("region", { name: "Hash chain" });
    expect(await within(chain).findByText("Intact")).toBeTruthy();
    const windowTitleThenStatusAsTheE2eReadsIt = /^Hash chain\s*Intact/;
    expect(chain.textContent).toMatch(windowTitleThenStatusAsTheE2eReadsIt);
    expect(within(chain).getByRole("button", { name: "Check again" })).toBeTruthy();
    const filter = within(main()).getByRole("region", { name: "Filter" });
    expect(within(filter).getByRole("button", { name: "Apply filters" })).toBeTruthy();
    const records = within(main()).getByRole("region", { name: "Records" });
    const table = await within(records).findByRole("table", {
      name: "Audit records, newest first. Times in Zurich time.",
    });
    const namedFocusableScrollRegion = within(records).getByRole("region", {
      name: "Audit records, newest first. Times in Zurich time.",
    });
    expect(namedFocusableScrollRegion.getAttribute("tabindex")).toBe("0");
    expect(namedFocusableScrollRegion.contains(table)).toBe(true);
    const cellsInTheOrderTheE2eReads = within(table).getAllByRole("row")[1]?.children;
    expect(cellsInTheOrderTheE2eReads?.[RESOURCE_CELL]?.textContent).toBe("ticket:SEC-INC-48213");
    expect(cellsInTheOrderTheE2eReads?.[DETAILS_CELL]?.getAttribute("data-label")).toBe("Details");
    const windowsThatFoldButNeverHide = [chain, filter, records];
    for (const window of windowsThatFoldButNeverHide) {
      expect(within(window).queryByRole("button", { name: /^Hide/ })).toBeNull();
    }
    const buttonThatEditsTheLog = within(main()).queryByRole("button", {
      name: /delete|edit|remove|save/i,
    });
    expect(buttonThatEditsTheLog).toBeNull();
  });

  it("names the first broken link of the chain", async () => {
    serveMe(["auditor"], [], "iaudit");
    serveRecords([[record(1200)]]);
    server.use(
      http.get(apiUrl("/audit/verify"), () =>
        HttpResponse.json({
          ok: false,
          checked: 811,
          headSeq: 1200,
          headHash: HASH_B,
          broken: { seq: 812, reason: "hash_mismatch", expected: HASH_A, found: HASH_B },
        }),
      ),
    );
    await renderApp("/audit", { entityDrawer: false });
    expect(await within(main()).findByText("Broken")).toBeTruthy();
    expect(
      within(main()).getByText(
        "First broken link at record #812: the stored hash does not match the record's content.",
      ),
    ).toBeTruthy();
  });

  it("filters by person, resource prefix, outcome and Zurich days, kept in the URL", async () => {
    serveMe(["auditor"], [], "iaudit");
    const params = serveRecords([[record(1200)]]);
    const { user, router } = await renderApp("/audit", { entityDrawer: false });
    await within(main()).findByRole("table");
    await user.type(within(main()).getByLabelText("Person (user ID)"), "rkeller");
    await user.type(within(main()).getByLabelText("Resource"), "ticket:*");
    await user.selectOptions(within(main()).getByLabelText("Outcome"), "denied");
    await user.type(within(main()).getByLabelText("From (Zurich day)"), "2026-10-27");
    await user.type(within(main()).getByLabelText("To (Zurich day, inclusive)"), "2026-10-28");
    await user.click(within(main()).getByRole("button", { name: "Apply filters" }));
    await waitFor(() =>
      expect(router.state.location.search).toEqual({
        actor: "rkeller",
        resource: "ticket:*",
        outcome: "denied",
        from: "2026-10-27",
        to: "2026-10-28",
      }),
    );
    await waitFor(() => expect(params.length).toBe(2));
    const sent = Object.fromEntries(params[1]?.entries() ?? []);
    expect(sent).toEqual({
      actorId: "rkeller",
      resourcePrefix: "ticket:",
      outcome: "denied",
      since: "2026-10-26T23:00:00.000Z",
      until: "2026-10-28T23:00:00.000Z",
      limit: "50",
    });
    await user.click(within(main()).getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(router.state.location.search).toEqual({}));
    expect((within(main()).getByLabelText("Person (user ID)") as HTMLInputElement).value).toBe("");
  });

  it("refuses a reversed day range without asking the API", async () => {
    serveMe(["auditor"], [], "iaudit");
    const params = serveRecords([[record(1200)]]);
    const { user } = await renderApp("/audit", { entityDrawer: false });
    await within(main()).findByRole("table");
    await user.type(within(main()).getByLabelText("From (Zurich day)"), "2026-10-28");
    await user.type(within(main()).getByLabelText("To (Zurich day, inclusive)"), "2026-10-27");
    await user.click(within(main()).getByRole("button", { name: "Apply filters" }));
    expect((await within(main()).findByRole("alert")).textContent).toBe(
      "The last day is before the first day.",
    );
    expect(params).toHaveLength(1);
  });

  it("pages to older records", async () => {
    serveMe(["auditor"], [], "iaudit");
    const params = serveRecords([
      [record(1200)],
      [record(1100, { action: "auth.login_succeeded" })],
    ]);
    const { user } = await renderApp("/audit?actor=rkeller", { entityDrawer: false });
    await within(main()).findByText("1 record shown, newest first.");
    await user.click(within(main()).getByRole("button", { name: "Show older records" }));
    expect(await within(main()).findByText("2 records shown, newest first.")).toBeTruthy();
    expect(within(main()).getByText("No older records.")).toBeTruthy();
    expect(params[1]?.get("cursor")).toBe("1100");
    expect(params[1]?.get("actorId")).toBe("rkeller");
  });

  it.each([["analyst_l2"], ["platform_admin"], ["employee"]])(
    "tells %s it is for auditors and asks the audit API nothing",
    async (role) => {
      serveMe([role]);
      const before = requestedUrls.length;
      await renderApp("/audit", { entityDrawer: false });
      expect((await within(main()).findByRole("alert")).textContent).toBe(
        "Only auditors read the audit trail.",
      );
      expect(auditRequests(before)).toEqual([]);
    },
  );

  it("uses no inline style (strict CSP)", async () => {
    serveMe(["auditor"], [], "iaudit");
    serveRecords([[record(1200)]]);
    await renderApp("/audit", { entityDrawer: false });
    await within(main()).findByRole("table");
    expect(main().querySelectorAll("[style], style, script")).toHaveLength(0);
  });
});
