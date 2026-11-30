import { randomUUID } from "node:crypto";

import { expect, test, type APIRequestContext, type Browser } from "@playwright/test";

import { answerKeycloak } from "../src/auth";
import { uvRun } from "../src/cli";
import { API_URL } from "../src/env";
import { cast, saveSession } from "../src/people";
import { changesWorld } from "../src/world";

/**
 * 9:30 Audit trail verify: after the whole run, the hash chain still verifies and holds
 * the run's events (logins, step-up, approvals, the access session, the assessment).
 *
 * FT-003: the file passes in any order. The live reset makes most of the demo's events
 * (R. Keller's step-up, transitions, comments and assessment, M. Steiner's approvals);
 * the setup below makes the two that only 01-demo makes, when no earlier file did: a
 * request of R. Keller's (M. Steiner rejects it, so nothing runs at a connector) and a
 * JIT session to LAPTOP-ZH-0412 on SEC-INC-48213, ended at once. In the full suite 01-demo
 * made both and the setup makes nothing. Changes the world: one rejected run on
 * SEC-HUN-48230 and one ended access session on SEC-INC-48213 (newest first, so 01-demo's
 * own session stays the first one its card shows).
 */
const people = cast();
changesWorld(
  "only when no earlier file made them: a rejected request of rkeller's on SEC-HUN-48230, an ended JIT session on SEC-INC-48213",
);
test.afterAll(() => people.close());

const INCIDENT = "SEC-INC-48213";

interface AuditRecord {
  action: string;
  actorId: string | null;
  seq: number;
  details?: { payload?: { actorRoles?: string[] } } | null;
}

function exportRecords(): AuditRecord[] {
  const result = uvRun(["vs-audit", "export", "--format", "jsonl", "--no-checkpoint"]);
  expect(result.status, result.stderr).toBe(0);
  return result.stdout
    .split("\n")
    .filter((line) => line.startsWith("{"))
    .map((line) => JSON.parse(line) as AuditRecord);
}

/** A hunt R. Keller works on (02-negative's self-approval check uses it the same way). */
const HUNT = "SEC-HUN-48230";
const LAPTOP = "LAPTOP-ZH-0412";

function made(records: AuditRecord[], action: string, actor?: string): boolean {
  return records.some((r) => r.action === action && (actor === undefined || r.actorId === actor));
}

/** R. Keller requests a block of the C2 address; M. Steiner rejects it (nothing runs). */
async function requestRejected(browser: Browser): Promise<void> {
  const requester = (await people.get(browser, "rkeller")).context.request;
  const created = await requester.post(`${API_URL}/api/v1/tickets/${HUNT}/action-runs`, {
    data: {
      actionId: "endpoint.block_ioc",
      params: {
        indicatorType: "IpAddress",
        value: "203.0.113.47",
        title: "FT-003 e2e: a request of the audit setup",
        expirationDays: 1,
      },
      idempotencyKey: `e2e-${randomUUID()}`,
    },
  });
  expect(created.status(), await created.text()).toBe(202);
  const run = (await created.json()) as { id: string };
  const approver = (await people.get(browser, "msteiner")).context.request;
  const listed = await approver.get(`${API_URL}/api/v1/approvals?pending=true`);
  expect(listed.ok()).toBe(true);
  const approval = (
    (await listed.json()) as { items: { id: string; subjectId: string }[] }
  ).items.find((a) => a.subjectId === run.id);
  expect(approval, "M. Steiner can decide the request").toBeDefined();
  const rejected = await approver.post(
    `${API_URL}/api/v1/approvals/${approval?.id ?? ""}/decision`,
    { data: { decision: "reject", note: "FT-003 e2e: the audit setup's request is not run." } },
  );
  expect(rejected.status(), await rejected.text()).toBe(200);
}

/** R. Keller connects to LAPTOP-ZH-0412 with step-up MFA (as 01-demo 6:30) and ends it. */
async function sessionStartedAndEnded(browser: Browser): Promise<void> {
  const { context, page } = await people.get(browser, "rkeller");
  const since = new Date(Date.now() - 60_000).toISOString();
  await page.goto(`/tickets/${INCIDENT}`);
  const access = page.getByRole("region", { name: "Privileged access" });
  const connect = access.getByRole("button", { name: `Connect to ${LAPTOP}` });
  await connect.click();
  const prompt = access.getByRole("group", { name: "Confirm with MFA" });
  const session = access.getByRole("article", { name: `Access session to ${LAPTOP}` }).first();
  await expect(prompt.or(session).first()).toBeVisible();
  if (await prompt.isVisible()) {
    await prompt.getByRole("link", { name: "Verify with MFA" }).click();
    await answerKeycloak(page, "rkeller");
    await page.waitForURL(new RegExp(`/tickets/${INCIDENT}`));
    await test.step("the step-up rotates the session cookie: save the new one", async () => {
      await saveSession(context, "rkeller");
    });
    await connect.click();
  }
  try {
    await expect(session).toContainText("Active", { timeout: 30_000 });
    await session.getByRole("button", { name: /^End session/ }).click();
    await expect(session).toContainText("Ended", { timeout: 30_000 });
  } finally {
    await test.step("never leave a session of the setup open on the demo incident (01-demo connects there)", async () => {
      await endOpenSessions(context.request, since);
    });
  }
}

/** Ends the setup's open sessions on SEC-INC-48213 (waiting, activating or active). */
async function endOpenSessions(request: APIRequestContext, since: string): Promise<void> {
  const listed = await request.get(`${API_URL}/api/v1/tickets/${INCIDENT}/access-sessions`);
  expect(listed.ok()).toBe(true);
  const sessions = (await listed.json()) as {
    id: string;
    createdAt?: string | null;
    endedAt?: string | null;
  }[];
  const mine = sessions.filter(
    (s) => !s.endedAt && new Date(s.createdAt ?? 0).getTime() >= new Date(since).getTime(),
  );
  for (const open of mine) {
    const ended = await request.post(`${API_URL}/api/v1/access-sessions/${open.id}/end`);
    expect([200, 409], await ended.text()).toContain(ended.status());
  }
}

test.beforeAll(async ({ browser }) => {
  test.setTimeout(5 * 60_000);
  const records = exportRecords();
  if (!made(records, "action_run.requested", "rkeller")) await requestRejected(browser);
  if (
    !made(records, "access_session.started", "rkeller") ||
    !made(records, "access_session.ended")
  ) {
    await sessionStartedAndEnded(browser);
  }
  await test.step("the audit writer appends from the outbox every 2 s", async () => {
    await expect
      .poll(
        () => {
          const now = exportRecords();
          return (
            made(now, "action_run.requested", "rkeller") &&
            made(now, "access_session.started", "rkeller") &&
            made(now, "access_session.ended")
          );
        },
        { message: "the setup's records are chained", timeout: 60_000 },
      )
      .toBe(true);
  });
});

test("9:30 the audit chain verifies after the run", async () => {
  await test.step("the audit writer appends from the outbox every 2 s; wait until it caught up with the run's logins", async () => {
    await expect
      .poll(() => exportRecords().some((r) => r.action === "auth.login_succeeded"), {
        timeout: 30_000,
      })
      .toBe(true);
  });
  const verify = uvRun(["vs-audit", "verify"]);
  expect(verify.status, `${verify.stdout}\n${verify.stderr}`).toBe(0);
  expect(verify.stdout).toMatch(/^OK: \d+ records, head seq \d+ hash [0-9a-f]{64}/m);
});

test("9:30 the audit chain holds the demo's events", () => {
  /** Steps that failed earlier in the run leave their events out; each gap is listed. */
  const records = exportRecords();
  const byActor = (actor: string) =>
    new Set(records.filter((r) => r.actorId === actor).map((r) => r.action));
  const rkeller = [...byActor("rkeller")];
  const msteiner = [...byActor("msteiner")];
  for (const action of [
    "auth.login_succeeded",
    "auth.step_up_succeeded",
    "action_run.requested",
    "comment.created",
    "access_session.started",
    "reporting.assessed",
    "reporting.submitted",
    "ticket.transitioned",
  ]) {
    expect.soft(rkeller, `rkeller: ${action}`).toContain(action);
  }
  expect.soft(msteiner, "msteiner: login").toContain("auth.login_succeeded");
  /** AN-045: approver never opens by default; he activates it with the step-up. */
  const approverActivatedByTheStepUp = "auth.step_up_succeeded";
  expect.soft(msteiner, "msteiner: step-up").toContain(approverActivatedByTheStepUp);
  expect.soft(msteiner, "msteiner: approval").toContain("action_run.approved");
  const all = records.map((r) => r.action);
  expect.soft(all, "revocation").toContain("access_session.ended");
});

test("9:30 every audit record of a person's request names the roles active then (LV-040)", () => {
  /**
   * A KNOTS session starts with the default role only: R. Keller works as SOC L2 (and
   * Employee); M. Steiner starts with none (AN-045) and works as approver after the
   * step-up. The roles are the ones active at that moment, never more than the person is
   * eligible for.
   */
  const records = exportRecords();
  const eligible: Record<string, string[]> = {
    rkeller: ["employee", "analyst_l1", "analyst_l2", "incident_responder"],
    msteiner: ["approver", "auditor"],
  };
  const requests: Record<string, string[]> = {
    rkeller: ["action_run.requested", "comment.created", "ticket.transitioned"],
    msteiner: ["action_run.approved"],
  };
  for (const [person, actions] of Object.entries(requests)) {
    for (const action of actions) {
      const theirs = records.filter((r) => r.actorId === person && r.action === action);
      expect.soft(theirs.length, `${person}: ${action}`).toBeGreaterThan(0);
      for (const record of theirs) {
        const roles = record.details?.payload?.actorRoles;
        expect.soft(roles, `${person} ${action} #${record.seq}: actorRoles`).toBeDefined();
        expect.soft(roles?.length ?? 0, `${person} #${record.seq}: some role`).toBeGreaterThan(0);
        for (const role of roles ?? []) {
          expect.soft(eligible[person], `${person} #${record.seq}: ${role}`).toContain(role);
        }
      }
    }
  }
  /**
   * Each session's first role is one record too: rkeller's default, msteiner's approver
   * activated with the step-up (AN-045).
   */
  const firstRoleRecorded = ["rkeller", "msteiner"];
  for (const person of firstRoleRecorded) {
    expect
      .soft(
        records.some((r) => r.actorId === person && r.action === "role.activated"),
        `${person}: role.activated`,
      )
      .toBe(true);
  }
});

test("9:30 auditor: the audit trail of SEC-INC-48213 and the chain status, in the UI", async ({
  browser,
}) => {
  const page = await people.page(browser, "auditor1");
  await page.goto(`/tickets/${INCIDENT}`);
  /** On the work item: its own records, the run's state changes by R. Keller among them. */
  const slot = page.getByRole("region", { name: "Audit trail" });
  const records = slot.getByRole("table", { name: `Audit records of ${INCIDENT}, newest first` });
  await expect(records).toBeVisible();
  await test.step("the audit writer appended them long ago (every 2 s); the files before this one ran", async () => {
    await expect(
      records
        .getByRole("row")
        .filter({ hasText: "ticket.transitioned" })
        .filter({ hasText: "R. Keller (rkeller)" })
        .first(),
    ).toBeVisible();
  });
  await expect(page.getByRole("form", { name: "Add a comment" })).toHaveCount(0);

  await test.step("one click to the audit trail, filtered to the work item, with the chain checked", async () => {
    await slot.getByRole("link", { name: `Open ${INCIDENT} in the audit trail` }).click();
    await expect(page).toHaveURL(/\/audit\?resource=ticket%3ASEC-INC-48213/);
    await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toHaveText(
      "Audit trail",
    );
    const chain = page
      .getByRole("main")
      .getByText(/^Hash chain/)
      .first();
    await expect(page.getByRole("main")).toContainText(/Hash chain\s*Intact/);
    await expect(page.getByRole("main")).toContainText(/\d+ records checked, up to record #\d+\./);
    await expect(page.getByRole("textbox", { name: "Resource" })).toHaveValue(`ticket:${INCIDENT}`);
    const table = page
      .getByRole("region", { name: "Records" })
      .getByRole("table", { name: /^Audit records, newest first/ });
    await expect(table.getByRole("row").nth(1)).toBeVisible();
    const resources = await table
      .getByRole("rowgroup")
      .nth(1)
      .getByRole("row")
      .evaluateAll((rows) => rows.map((row) => row.children[4]?.textContent?.trim() ?? ""));
    expect(new Set(resources)).toEqual(new Set([`ticket:${INCIDENT}`]));
    await page.getByRole("button", { name: "Check again" }).click();
    await expect(chain).toBeVisible();
    await expect(page.getByRole("main")).toContainText(/Hash chain\s*Intact/);
  });
});

test("9:30 the audit trail is internal audit's: an analyst has none", async ({ browser }) => {
  const page = await people.page(browser, "rkeller");
  await page.goto(`/tickets/${INCIDENT}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Malware contained on LAPTOP-ZH-0412",
  );
  await expect(page.getByRole("region", { name: "Context" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Audit trail" })).toHaveCount(0);
  await page.goto("/audit");
  await expect(page.getByRole("main")).toContainText("Only auditors read the audit trail.");
  await expect(page.getByRole("table", { name: /^Audit records/ })).toHaveCount(0);
});
