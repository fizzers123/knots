import { expect, test, type APIRequestContext, type Browser, type Page } from "@playwright/test";

import { WORLD_URL, worldAdminToken } from "../src/changes";
import { API_URL } from "../src/env";
import { cast } from "../src/people";
import { changesWorld } from "../src/world";

const PRINTER_IP = "198.51.100.110";
const PRINTER_REF = `ip:${PRINTER_IP}`;
/** An address with no case on it (TEST-NET-2), for suppressions the sweep must not touch. */
const QUIET_REF = "ip:198.51.100.130";
const DC_CASE = "SEC-INC-48050";
const STEALER_CASE = "SEC-INC-48213";
const REASON = "e2e FT-030: printer discovery of PRT-ZH-01 every hour, reported as a port scan.";
const END_REASON = "e2e FT-030: the demo run is over, the printer suppression ends.";
const MINUTE = 60_000;

/**
 * FT-030 (ADR 0025 S9): the SOC suppresses noise inside the guardrails the owners set.
 *
 * 1. A. Vogel (SOC L1) opens one of the hourly `tcp_port_scan` signals of the print server
 *    PRT-ZH-01 (198.51.100.110, FortiAnalyzer), clicks "Suppress similar", previews the
 *    last 30 days and requests it, with a new problem ticket as its home.
 * 2. R. Keller (SOC L2) approves the peer step in the Approvals inbox: it becomes active.
 * 3. The next sweep (injected into the slot's mock world, as the hourly one would come) is
 *    stored as `suppressed` with "Suppressed by SUP-n until …".
 * 4. The domain controller case (SEC-INC-48050, Sentinel on DC-ZH-01) is refused with
 *    `tier0_scope`, in words, and offers no request.
 * 5. On SEC-INC-48213, the credential stealer alert (high) cannot be suppressed.
 * 6. The review trigger: a high alert on the printer opens an incident, the suppression is
 *    suspended at once, the incident (SOC L1) shows what was suppressed on its entities, and
 *    K. Zimmermann (SOC lead) ends it after the review with a note.
 *
 * FT-092 adds, each with suppressions of its own (set up through the API, the step under
 * test in the UI), after the printer suppression ended:
 *
 * 7. S9 step 4: R. Keller's 30-day request needs a SOC lead; K. Zimmermann (team
 *    soc-leads, the detection owner team, ADR 0025 Q1) decides that step in the inbox.
 * 8. A. Vogel renews her suppression; R. Keller approves the renewal (revision 2) in the inbox.
 * 9. A. Vogel withdraws a request: it never took effect.
 * 10. The downgrade outcome: R. Keller's "Lower the priority" suppression records the next
 *     sweep as "Priority lowered" and leaves the signal visible; she flags that match, which
 *     suspends the suppression at once.
 * 11. K. Zimmermann's "Suspend all…": the dry run names the active suppressions and writes
 *     nothing; the confirmation suspends them.
 *
 * The steps 1 to 6 share one suppression, so the file runs in order. FT-003: the file sets
 * up what it needs and declares what it leaves; a suppression an earlier run of this file
 * left in force or waiting is ended or withdrawn first, and every suppression of this run is
 * ended at the end of its test (never left hiding).
 * Needs `VIBESOAR_MOCK_WORLD_URL` and `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE` (step 3, 6).
 */
const people = cast();
const run = Date.now().toString(36);
let suppressionId = "";
let home = "";

test.describe.configure({ mode: "serial" });
changesWorld(
  "a problem ticket SEC-PRB-… as the home of the printer suppression",
  "a printer suppression SUP-n requested, approved and ended (never left active)",
  "two injected FortiAnalyzer items from PRT-ZH-01; the high one opens an incident",
  "FT-092: six more problem tickets SEC-PRB-… and their suppressions, each ended or withdrawn",
  "FT-092: two injected medium FortiAnalyzer items from 198.51.100.120 (kept visible, one downgraded)",
);

interface Json {
  [key: string]: unknown;
}

async function json(request: APIRequestContext, path: string): Promise<Json> {
  const response = await request.get(`${API_URL}/api/v1${path}`);
  expect(response.ok(), `${path}: ${String(response.status())}`).toBe(true);
  return (await response.json()) as Json;
}

function items(page: Json): Json[] {
  return (page["items"] as Json[] | undefined) ?? [];
}

async function until<T>(what: string, ms: number, probe: () => Promise<T | undefined>): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const found = await probe();
    if (found !== undefined) return found;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((done) => setTimeout(done, 5_000));
  }
}

interface Hosts {
  src: string;
  dst: string;
}

const PRINTER_HOSTS: Hosts = { src: PRINTER_REF, dst: "ip:192.0.2.77" };
/** FT-092: documentation addresses no device, case or other suppression of the world names. */
const LOWERED: Hosts = { src: "ip:198.51.100.120", dst: "ip:198.51.100.121" };

/** One raw FortiAnalyzer log into the slot's mock world (PROD tenant), as the product would. */
async function injectForti(
  severity: string,
  attack: string,
  logtype: string,
  id: string,
  hosts: Hosts = PRINTER_HOSTS,
) {
  const now = Math.floor(Date.now() / 1000);
  const srcip = hosts.src.slice("ip:".length);
  const dstip = hosts.dst.slice("ip:".length);
  const response = await fetch(`${WORLD_URL}/_world/prod/inject`, {
    method: "POST",
    headers: { Authorization: `Bearer ${worldAdminToken()}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      events: [
        {
          product: "fortianalyzer",
          kind: "alert",
          eventId: `fortianalyzer-e2e-${id}`,
          entityIds: [hosts.src, hosts.dst],
          payload: {
            alertid: `e2e-${id}`,
            alerttime: now,
            itime: now,
            devid: "FGVM00EXAMPLE001",
            devname: "fw-zh-01",
            vd: "root",
            logtype,
            severity,
            attack,
            action: "detected",
            srcip,
            dstip,
            dstport: 9100,
            proto: 6,
            policyid: 17,
            user: "",
          },
        },
      ],
    }),
  });
  expect(response.status, "the mock world takes the item").toBe(200);
}

/**
 * FT-003: a suppression an earlier run of this file left behind ends first (A. Vogel's
 * and R. Keller's, each by its creator).
 */
async function endWhatAnEarlierRunLeft(browser: Browser): Promise<void> {
  for (const creator of ["avogel", "rkeller"] as const) {
    const own = await people.page(browser, creator);
    for (const state of ["active", "requested", "suspended"]) {
      const left = await json(own.request, `/suppressions?state=${state}&sourceId=fortianalyzer`);
      for (const s of items(left)) {
        if (s["createdBy"] !== creator) continue;
        const path = state === "requested" ? "withdrawal" : "end";
        const body = state === "requested" ? { note: "e2e FT-030: rerun" } : { reason: END_REASON };
        await own.request.post(`${API_URL}/api/v1/suppressions/${String(s["id"])}/${path}`, {
          data: body,
        });
      }
    }
  }
}

test.afterAll(async () => {
  await people.close();
});

test("A. Vogel previews the printer's sweeps and requests a suppression", async ({ browser }) => {
  const page = await people.page(browser, "avogel");
  await endWhatAnEarlierRunLeft(browser);
  const recent = await json(page.request, "/signals?sourceId=fortianalyzer&limit=200");
  const sweep = items(recent).find(
    (s) =>
      String(s["title"]).startsWith("tcp_port_scan") &&
      ((s["entityRefs"] as string[] | undefined) ?? []).includes(PRINTER_REF) &&
      s["suppressionId"] == null,
  );
  expect(sweep, "a sweep of PRT-ZH-01 in the newest FortiAnalyzer signals").toBeDefined();
  await page.goto(`/signals/${String(sweep?.["id"])}`);
  await page.getByRole("button", { name: /^Suppress signals similar to tcp_port_scan/ }).click();
  const dialog = page.getByRole("dialog", { name: "Suppress similar signals" });
  await expect(dialog.getByLabel("Title text")).toHaveValue("tcp_port_scan");
  await expect(dialog.getByRole("checkbox", { name: PRINTER_REF })).toBeChecked();
  await expect(dialog.getByLabel("A new problem ticket")).toBeChecked();
  await dialog.getByLabel("Reason (20 to 500 characters)").fill(REASON);
  await dialog.getByRole("button", { name: "Preview the last 30 days" }).click();
  const preview = dialog.getByRole("region", { name: "What it would have matched" });
  await expect(preview).toBeVisible({ timeout: 30_000 });
  const matched = (await preview.getByTestId("suppression-preview-matched").textContent()) ?? "";
  const count = Number(/(\d+) signals? in the last 30 days/.exec(matched)?.[1] ?? "0");
  expect(count, "about one sweep an hour over 30 days").toBeGreaterThanOrEqual(24);
  await expect(preview.getByRole("list", { name: "Approvals it needs" })).toHaveText(
    "An L2 analyst or a SOC lead",
  );
  await expect(preview.getByText("Within the limits.")).toBeVisible();
  await dialog.getByRole("button", { name: "Request the suppression" }).click();
  const created = dialog.getByTestId("suppression-created");
  await expect(created).toContainText(
    /SUP-\d+ requested\. It hides nothing until it is approved\./,
  );
  const text = (await created.textContent()) ?? "";
  suppressionId = /SUP-\d+/.exec(text)?.[0] ?? "";
  home = /SEC-PRB-\d+/.exec(text)?.[0] ?? "";
  expect(suppressionId).toMatch(/^SUP-\d+$/);
  expect(home).toMatch(/^SEC-PRB-\d+$/);
  const record = await json(page.request, `/suppressions/${suppressionId}`);
  expect((record["suppression"] as Json)["state"]).toBe("requested");
});

test("R. Keller approves the peer step in the inbox and it takes effect", async ({ browser }) => {
  test.skip(suppressionId === "", "no suppression was requested");
  await test.step("four-eyes: the creator never decides her own suppression, also through the API", async () => {
    const avogel = await people.page(browser, "avogel");
    const detail = await json(avogel.request, `/suppressions/${suppressionId}`);
    const revision = (detail["revisions"] as Json[])[0] ?? {};
    const own = await avogel.request.post(
      `${API_URL}/api/v1/suppressions/${suppressionId}/decision`,
      {
        data: {
          revision: 1,
          step: "peer",
          decision: "approve",
          scopeSha256: revision["scopeSha256"],
          previewSha256: revision["previewSha256"],
        },
      },
    );
    expect(own.status()).toBe(403);
    expect(((await own.json()) as { details?: { reason?: string } }).details?.reason).toBe(
      "approver_is_creator",
    );
  });

  const page = await people.page(browser, "rkeller");
  await page.goto("/approvals");
  const waiting = page.getByRole("region", { name: "Waiting for a decision" });
  const card = waiting.getByRole("article", { name: new RegExp(`^${home} `) });
  await expect(card).toHaveCount(1, { timeout: 30_000 });
  await expect(card.getByRole("link", { name: suppressionId })).toBeVisible();
  await expect(card).toContainText("signals would have been hidden");
  await card.getByRole("button", { name: `Approve ${suppressionId} (${home})` }).click();
  await expect(
    page.getByRole("status").filter({ hasText: `You approved ${suppressionId} (${home}).` }),
  ).toBeVisible();
  const record = await json(page.request, `/suppressions/${suppressionId}`);
  expect((record["suppression"] as Json)["state"]).toBe("active");
});

test("the next sweep is stored as suppressed by it", async ({ browser }) => {
  test.skip(suppressionId === "", "no suppression is active");
  test.setTimeout(10 * MINUTE);
  const page = await people.page(browser, "avogel");
  await injectForti("medium", "tcp_port_scan", "anomaly", `${run}-sweep`);
  const hidden = await until("the suppressed sweep", 6 * MINUTE, async () => {
    const found = items(await json(page.request, `/signals?suppressionId=${suppressionId}`));
    return found.length > 0 ? found[0] : undefined;
  });
  expect(hidden["disposition"]).toBe("suppressed");
  await page.goto(`/signals?suppressionId=${suppressionId}`);
  await expect(page.getByTestId("suppressed-by").first()).toContainText(
    new RegExp(`^Suppressed by ${suppressionId} until `),
  );
  await page.goto(`/signals/${String(hidden["id"])}`);
  await expect(page.getByTestId("suppressed-by")).toContainText(
    `Suppressed by ${suppressionId} until`,
  );
  await test.step("the home ticket lists it", async () => {
    await page.goto(`/tickets/${home}`);
    const panel = page.getByRole("region", { name: "Suppressions" });
    await expect(panel.locator(`[data-suppression-id="${suppressionId}"]`)).toContainText("Active");
  });
});

test("the domain controller case is refused with tier0_scope", async ({ browser }) => {
  const page = await people.page(browser, "avogel");
  await page.goto(`/tickets/${DC_CASE}`);
  const panel = page.getByRole("region", { name: "Suppressions" });
  await panel
    .getByRole("button", {
      name: /^Suppress signals similar to Privileged account used outside the change window/,
    })
    .first()
    .click();
  const dialog = page.getByRole("dialog", { name: "Suppress similar signals" });
  await expect(dialog.getByRole("checkbox", { name: "device:dc-zh-01" })).toBeChecked();
  await dialog
    .getByLabel("Reason (20 to 500 characters)")
    .fill("e2e FT-030: emergency changes without their link in the change tool.");
  await dialog.getByRole("button", { name: "Preview the last 30 days" }).click();
  const refused = dialog.getByRole("list", { name: "Refused" });
  await expect(refused.locator('[data-reason="tier0_scope"]')).toContainText(
    "A tier-0 system is in the scope",
  );
  await expect(dialog.getByRole("button", { name: "Request the suppression" })).toBeDisabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
});

test("the credential stealer alert of SEC-INC-48213 cannot be suppressed", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${STEALER_CASE}`);
  const panel = page.getByRole("region", { name: "Suppressions" });
  const signals = panel.getByRole("region", { name: "Signals of this work item" });
  const blocked = signals.locator('button[data-blocked="severity_not_suppressible"]');
  await expect(blocked.first()).toBeVisible({ timeout: 30_000 });
  await expect(blocked.first()).toBeDisabled();
  await expect(signals.getByTestId("suppress-blocked").first()).toContainText(
    "High and critical signals are never suppressed",
  );
});

test("a high alert on the printer suspends it for review; a SOC lead ends it", async ({
  browser,
}) => {
  test.skip(suppressionId === "", "no suppression is active");
  test.setTimeout(10 * MINUTE);
  /** SOC L1 gets the new incident (routing); A. Vogel reads it and the suppression. */
  const analyst = await people.page(browser, "avogel");
  await injectForti("high", "Botnet.CnC.Traffic", "ips", `${run}-high`);
  await until("the review trigger", 6 * MINUTE, async () => {
    const record = await json(analyst.request, `/suppressions/${suppressionId}`);
    const s = record["suppression"] as Json;
    return s["state"] === "suspended" ? s : undefined;
  });
  const high = items(
    await json(analyst.request, "/signals?sourceId=fortianalyzer&severity=high&limit=50"),
  ).find((s) => s["externalId"] === `e2e-${run}-high`);
  const incident = String(high?.["ticketId"] ?? "");
  expect(incident, "the high alert opened or joined an incident").toMatch(/^SEC-INC-\d+$/);
  await analyst.goto(`/tickets/${incident}`);
  await expect(analyst.getByTestId("suppressed-context")).toContainText(
    new RegExp(`signals? on ${PRINTER_REF} (was|were) suppressed by ${suppressionId}`),
  );

  const lead = await people.page(browser, "kzimmermann");
  await lead.goto(`/suppressions/${suppressionId}`);
  const review = lead.getByRole("region", { name: "Review" });
  await review.getByRole("button", { name: "Review" }).click();
  await review
    .getByLabel("Note (20 to 500 characters)")
    .fill("e2e FT-030: a C2 alert from the print server, no more hiding.");
  await review.getByRole("button", { name: "End after review" }).click();
  await expect(lead.getByText("Ended.")).toBeVisible();
  const record = await json(lead.request, `/suppressions/${suppressionId}`);
  expect((record["suppression"] as Json)["state"]).toBe("ended");
});

test("nothing is left hiding", async ({ browser }) => {
  test.skip(suppressionId === "", "no suppression was requested");
  const page = await people.page(browser, "avogel");
  const record = await json(page.request, `/suppressions/${suppressionId}`);
  const state = (record["suppression"] as Json)["state"];
  if (state === "active" || state === "suspended") {
    const ended = await page.request.post(`${API_URL}/api/v1/suppressions/${suppressionId}/end`, {
      data: { reason: END_REASON },
    });
    expect(ended.ok(), await ended.text()).toBe(true);
  } else if (state === "requested") {
    await page.request.post(`${API_URL}/api/v1/suppressions/${suppressionId}/withdrawal`, {
      data: { note: "e2e FT-030: the run ends" },
    });
  }
  const after = await json(page.request, `/suppressions/${suppressionId}`);
  expect(["ended", "withdrawn", "expired"]).toContain((after["suppression"] as Json)["state"]);
});

const DAY = 24 * 60 * MINUTE;
/** Twice the worker's matching cache age (5 s), so an activation is in force for it. */
const CACHE_MAX_AGE_MS = 10_000;

/**
 * The worker's matching cache picks an activation up within its maximum age
 * (VIBESOAR_SUPPRESSIONS_CACHE_SECONDS, 5 s; ADR 0025 S1): the next item comes after it.
 */
async function untilTheMatchingCacheHasTheActivation(): Promise<void> {
  await new Promise((done) => setTimeout(done, CACHE_MAX_AGE_MS));
}

async function post(request: APIRequestContext, path: string, data: object): Promise<Json> {
  const response = await request.post(`${API_URL}/api/v1${path}`, { data });
  expect(response.ok(), `${path}: ${String(response.status())} ${await response.text()}`).toBe(
    true,
  );
  return (await response.json()) as Json;
}

/** A problem ticket of `team` as the home of a suppression of this run. */
async function newHome(request: APIRequestContext, team: string, what: string): Promise<string> {
  const created = await post(request, "/tickets", {
    type: "problem",
    title: `e2e FT-092: ${what}`,
    priority: "low",
    assignmentGroupId: team,
  });
  return String(created["id"]);
}

/**
 * A suppression of the printer that matches nothing (its title prefix is this run's own),
 * requested through the API; the step under test is done in the UI.
 */
async function requestQuiet(
  request: APIRequestContext,
  home: string,
  tag: string,
  days: number,
  entity: string = PRINTER_REF,
): Promise<string> {
  /** A little under the days, so the activation a moment later still fits the role. */
  const expiresAt = new Date(Date.now() + days * DAY - 10 * MINUTE).toISOString();
  const created = await post(request, "/suppressions", {
    ticketId: home,
    reason: `e2e FT-092: the ${tag} noise of PRT-ZH-01 during the run.`,
    scope: {
      sourceId: "fortianalyzer",
      kinds: ["alert"],
      severities: ["medium"],
      detection: { titlePrefix: `e2e_noise_${run}_${tag}` },
      entities: [entity],
    },
    expiresAt,
  });
  return String(created["id"]);
}

/** Approves the waiting step `step` of `id`, bound to the revision and its hashes. */
async function approve(request: APIRequestContext, id: string, step = "peer"): Promise<Json> {
  const detail = await json(request, `/suppressions/${id}`);
  const waiting = Number(
    detail["pendingRevision"] ?? (detail["suppression"] as Json)["revision"] ?? 1,
  );
  const revision = (detail["revisions"] as Json[]).find((r) => r["revision"] === waiting) ?? {};
  return post(request, `/suppressions/${id}/decision`, {
    revision: waiting,
    step,
    decision: "approve",
    scopeSha256: revision["scopeSha256"],
    previewSha256: revision["previewSha256"],
  });
}

async function stateOf(request: APIRequestContext, id: string): Promise<Json> {
  return (await json(request, `/suppressions/${id}`))["suppression"] as Json;
}

/** Never left hiding or waiting: ended (by its creator or a SOC lead) or withdrawn. */
async function settle(request: APIRequestContext, id: string): Promise<void> {
  const state = (await stateOf(request, id))["state"];
  if (state === "active" || state === "suspended") {
    await post(request, `/suppressions/${id}/end`, { reason: END_REASON });
  } else if (state === "requested") {
    await post(request, `/suppressions/${id}/withdrawal`, { note: "e2e FT-092: the run ends" });
  }
}

/** The inbox card of `home`'s suppression, as in step 2. */
function inboxCard(page: Page, home: string) {
  return page
    .getByRole("region", { name: "Waiting for a decision" })
    .getByRole("article", { name: new RegExp(`^${home} `) });
}

test("S9 step 4: K. Zimmermann decides the SOC lead step of a 30-day request", async ({
  browser,
}) => {
  const keller = await people.page(browser, "rkeller");
  const own = await newHome(keller.request, "soc-l2", "30 days of printer noise");
  const id = await requestQuiet(keller.request, own, "lead", 30);
  try {
    const detail = await json(keller.request, `/suppressions/${id}`);
    const steps = (detail["revisions"] as Json[])[0]?.["approvalSteps"];
    expect(steps, "30 days is above daysAbove: 7").toEqual(["peer", "soc_lead"]);
    /** The peer: P. Frei, SOC L2 at sign-in (a detection team). */
    const frei = await people.page(browser, "pfrei");
    expect((await approve(frei.request, id))["state"]).toBe("requested");

    /** K. Zimmermann's only team is soc-leads (capability orchestration): the owner team. */
    const lead = await people.page(browser, "kzimmermann");
    await lead.goto("/approvals");
    const card = inboxCard(lead, own);
    await expect(card).toHaveCount(1, { timeout: 30_000 });
    await expect(card.getByRole("link", { name: id })).toBeVisible();
    await expect(card).toContainText("Step 2 of 2");
    await card.getByRole("button", { name: `Approve ${id} (${own})` }).click();
    await expect(
      lead.getByRole("status").filter({ hasText: `You approved ${id} (${own}).` }),
    ).toBeVisible();
    expect((await stateOf(lead.request, id))["state"]).toBe("active");
  } finally {
    await settle(keller.request, id);
  }
});

test("A. Vogel renews her suppression; R. Keller approves the renewal", async ({ browser }) => {
  const vogel = await people.page(browser, "avogel");
  const keller = await people.page(browser, "rkeller");
  const own = await newHome(vogel.request, "soc-l1", "renewed printer noise");
  /** Five days: inside the renewal window (renewal.windowDays: 7) at once. */
  const id = await requestQuiet(vogel.request, own, "renew", 5);
  try {
    expect((await approve(keller.request, id))["state"]).toBe("active");
    await vogel.goto(`/suppressions/${id}`);
    await vogel.getByRole("button", { name: "Renew…" }).click();
    const dialog = vogel.getByRole("dialog", { name: "Renew this suppression" });
    await dialog.getByLabel("New expiry after (days)").fill("7");
    await dialog.getByRole("button", { name: "Renew…" }).click();
    await expect(vogel.getByText("Renewal requested.")).toBeVisible();
    const waiting = await json(vogel.request, `/suppressions/${id}`);
    expect(waiting["pendingRevision"]).toBe(2);
    expect((waiting["suppression"] as Json)["state"], "in force meanwhile").toBe("active");

    await keller.goto("/approvals");
    const card = inboxCard(keller, own);
    await expect(card).toHaveCount(1, { timeout: 30_000 });
    await expect(card).toContainText("renewal (revision 2)");
    await card.getByRole("button", { name: `Approve ${id} (${own})` }).click();
    await expect(
      keller.getByRole("status").filter({ hasText: `You approved ${id} (${own}).` }),
    ).toBeVisible();
    const renewed = await json(vogel.request, `/suppressions/${id}`);
    const record = renewed["suppression"] as Json;
    expect([record["state"], record["revision"], record["renewals"]]).toEqual(["active", 2, 1]);
    expect(renewed["pendingRevision"]).toBeNull();
  } finally {
    await settle(vogel.request, id);
  }
});

test("A. Vogel withdraws a request; it never took effect", async ({ browser }) => {
  const vogel = await people.page(browser, "avogel");
  const own = await newHome(vogel.request, "soc-l1", "withdrawn printer noise");
  const id = await requestQuiet(vogel.request, own, "withdraw", 3);
  try {
    await vogel.goto(`/suppressions/${id}`);
    await vogel.getByRole("button", { name: "Withdraw the request" }).click();
    const dialog = vogel.getByRole("dialog", { name: "Withdraw this request" });
    await dialog.getByLabel("Note (optional)").fill("e2e FT-092: asked by mistake.");
    await dialog.getByRole("button", { name: "Withdraw the request" }).click();
    await expect(vogel.getByText("Withdrawn.")).toBeVisible();
    const record = await stateOf(vogel.request, id);
    expect([record["state"], record["startsAt"] ?? null]).toEqual(["withdrawn", null]);
    /** Nothing waits in the inbox any more. */
    const keller = await people.page(browser, "rkeller");
    const inbox = items(await json(keller.request, "/approvals/inbox?subjectType=suppression"));
    expect(inbox.filter((i) => i["ticketId"] === own)).toEqual([]);
  } finally {
    await settle(vogel.request, id);
  }
});

test("the downgrade outcome keeps the signal visible; a flag suspends it", async ({ browser }) => {
  test.setTimeout(14 * MINUTE);
  /**
   * A detection of this run from an address no device or open case knows, so the next one
   * neither joins an incident (step 6 opened one on the printer) nor meets another
   * suppression: what happens to it is the downgrade's alone.
   */
  const attack = `e2e_lowered_${run}`;
  const keller = await people.page(browser, "rkeller");
  await injectForti("medium", attack, "anomaly", `${run}-lowered-1`, LOWERED);
  const first = await until("the first lowered detection", 6 * MINUTE, async () =>
    items(await json(keller.request, "/signals?sourceId=fortianalyzer&limit=200")).find(
      (s) => s["externalId"] === `e2e-${run}-lowered-1`,
    ),
  );
  await keller.goto(`/signals/${String(first["id"])}`);
  await keller
    .getByRole("button", { name: new RegExp(`^Suppress signals similar to ${attack}`) })
    .click();
  const dialog = keller.getByRole("dialog", { name: "Suppress similar signals" });
  await expect(dialog.getByLabel("Title text")).toHaveValue(attack);
  await expect(dialog.getByRole("checkbox", { name: LOWERED.src })).toBeChecked();
  await dialog.getByLabel("What happens to a match").selectOption("downgrade");
  await dialog.getByLabel("Expires after (days)").fill("3");
  await dialog
    .getByLabel("Reason (20 to 500 characters)")
    .fill("e2e FT-092: keep this detection in triage at a lower priority for three days.");
  await dialog.getByRole("button", { name: "Preview the last 30 days" }).click();
  const preview = dialog.getByRole("region", { name: "What it would have matched" });
  await expect(preview).toBeVisible({ timeout: 30_000 });
  await expect(preview.getByText("Within the limits.")).toBeVisible();
  await dialog.getByRole("button", { name: "Request the suppression" }).click();
  const created = dialog.getByTestId("suppression-created");
  await expect(created).toContainText(/SUP-\d+ requested\./);
  const id = /SUP-\d+/.exec((await created.textContent()) ?? "")?.[0] ?? "";
  expect(id).toMatch(/^SUP-\d+$/);
  try {
    expect((await stateOf(keller.request, id))["outcome"]).toBe("downgrade");
    /** The peer: P. Frei, SOC L2 at sign-in. */
    const frei = await people.page(browser, "pfrei");
    expect((await approve(frei.request, id))["state"]).toBe("active");
    await untilTheMatchingCacheHasTheActivation();

    await injectForti("medium", attack, "anomaly", `${run}-lowered-2`, LOWERED);
    const match = await until("the downgraded match", 6 * MINUTE, async () =>
      items(await json(keller.request, `/suppressions/${id}/matches?limit=50`)).find(
        (m) => m["outcome"] === "downgraded",
      ),
    );
    expect(match["outcome"]).toBe("downgraded");
    /** Lowered, never hidden: the detection stays a signal for triage. */
    const kept = items(
      await json(keller.request, "/signals?sourceId=fortianalyzer&limit=200"),
    ).find((s) => s["externalId"] === `e2e-${run}-lowered-2`);
    expect(kept, "the downgraded detection is stored").toBeDefined();
    expect([kept?.["disposition"], kept?.["suppressionId"] ?? null]).toEqual(["new", null]);

    await keller.goto(`/suppressions/${id}`);
    const matches = keller.getByRole("region", { name: "Matches", exact: true });
    await expect(matches).toContainText("Priority lowered");
    await matches
      .getByRole("button", { name: /^Flag the match of/ })
      .first()
      .click();
    const flag = keller.getByRole("dialog", { name: "Flag this match as relevant" });
    await flag
      .getByLabel("Note (20 to 500 characters)")
      .fill("e2e FT-092: this detection came at an unusual hour, look at it.");
    await flag.getByRole("button", { name: "Flag and suspend" }).click();
    await expect(
      keller.getByText("Flagged: the suppression is suspended for review."),
    ).toBeVisible();
    const flagged = await stateOf(keller.request, id);
    expect([flagged["state"], flagged["reviewReason"]]).toEqual(["suspended", "review_required"]);
  } finally {
    await settle(keller.request, id);
  }
});

test("K. Zimmermann suspends all after a dry run that names them", async ({ browser }) => {
  const vogel = await people.page(browser, "avogel");
  const keller = await people.page(browser, "rkeller");
  const ids: string[] = [];
  try {
    for (const tag of ["all-one", "all-two"]) {
      const own = await newHome(vogel.request, "soc-l1", `printer noise ${tag}`);
      /**
       * AN-090: not the printer. The high alert of this file leaves an open incident on
       * it, and the worker's review sweep suspends any suppression of the printer as a
       * true positive within seconds, so the kill switch's dry run raced it.
       */
      const id = await requestQuiet(vogel.request, own, tag, 3, QUIET_REF);
      ids.push(id);
      expect((await approve(keller.request, id))["state"]).toBe("active");
    }
    const lead = await people.page(browser, "kzimmermann");
    await lead.goto("/suppressions");
    const kill = lead.getByRole("region", { name: "Suspend all suppressions" });
    await kill
      .getByLabel("Reason (20 to 500 characters)")
      .fill("e2e FT-092: a major incident, every suppression stops for review.");
    await kill.getByRole("button", { name: "Suspend all…" }).click();
    const confirm = lead.getByRole("dialog", { name: "Suspend every active suppression?" });
    const count = confirm.getByTestId("suspend-all-count");
    for (const id of ids) await expect(count).toContainText(id);
    await test.step("NFR-16: the dry run named them and wrote nothing", async () => {
      for (const id of ids) expect((await stateOf(vogel.request, id))["state"]).toBe("active");
    });
    await confirm.getByRole("button", { name: "Suspend them" }).click();
    await expect(lead.getByTestId("suspend-all-done")).toBeVisible();
    for (const id of ids) {
      const record = await stateOf(vogel.request, id);
      expect([record["state"], record["reviewReason"]], id).toEqual(["suspended", "suspended_all"]);
    }
  } finally {
    for (const id of ids) await settle(vogel.request, id);
  }
});
