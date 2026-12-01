import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Cookie,
  type Page,
} from "@playwright/test";

import { CONTEXT_OPTIONS } from "../../src/env";
import { VAR_DIR } from "../files";
import { signIn } from "../session";
import { encodeNarration, lineOf, readNarration, type Narration } from "./narration";
import { Pointer, addOverlay, caption, reveal, smoothScrollTo } from "./overlay";
import {
  LINE_GAP_MS,
  MAX_TAKE_SECONDS,
  MIN_TAKE_SECONDS,
  VIDEO_SIZE,
  scene,
  type PointerMark,
  type SceneId,
  type SceneMark,
} from "./storyboard";
import { opusWebm } from "./webm";

const INCIDENT = "SEC-INC-48213";
const INCIDENT_TITLE = "Malware contained on LAPTOP-ZH-0412";
const REQUEST = "FW-REQ-31402";
const REQUEST_REASON = "Finance staff only, until FSSO is live.";
const PURGE = "Purge mail from mailboxes";

const VIDEO_DIR = resolve(VAR_DIR, "demo-video");
const RAW_DIR = resolve(VIDEO_DIR, "raw");
const NARRATION_DIR = resolve(VIDEO_DIR, "narration");
const TAKE_FILE = resolve(VIDEO_DIR, "take.webm");
const NARRATION_TRACK_FILE = resolve(VIDEO_DIR, "narration.webm");
const TIMELINE_FILE = resolve(VIDEO_DIR, "timeline.json");

const TYPING_DELAY_MS = 45;
const RUN_FINISHED_MS = 90_000;

/**
 * The scenes as they happened in the take: when each started, when its caption (and so its
 * spoken line) began and when it ended, plus every moment the pointer rested on a target,
 * in seconds from the first frame of the recording, for the build step's trim, the
 * narration track and the stills.
 */
class Timeline {
  private readonly marks: SceneMark[] = [];
  private readonly pointerMarks: PointerMark[] = [];
  private current: { id: SceneId; startSeconds: number; captionSeconds?: number } | undefined;

  constructor(private readonly startedAt: number) {}

  now(): number {
    return (Date.now() - this.startedAt) / 1000;
  }

  begin(id: SceneId): void {
    this.end();
    this.current = { id, startSeconds: this.now() };
  }

  captioned(): void {
    if (this.current === undefined) throw new Error("timeline: a caption outside a scene");
    this.current.captionSeconds = this.now();
  }

  captionSeconds(): number {
    const at = this.current?.captionSeconds;
    if (at === undefined) throw new Error("timeline: the scene has no caption yet");
    return at;
  }

  sceneId(): SceneId {
    if (this.current === undefined) throw new Error("timeline: no scene");
    return this.current.id;
  }

  pointer(label: string): void {
    this.pointerMarks.push({ scene: this.sceneId(), label, seconds: this.now() });
  }

  end(): void {
    if (this.current === undefined) return;
    const { id, startSeconds, captionSeconds } = this.current;
    if (captionSeconds === undefined) throw new Error(`timeline: the scene ${id} had no caption`);
    this.marks.push({ id, startSeconds, captionSeconds, endSeconds: this.now() });
    this.current = undefined;
  }

  scenes(): SceneMark[] {
    return [...this.marks];
  }

  pointers(): PointerMark[] {
    return [...this.pointerMarks];
  }
}

/**
 * One take: the page, its timeline, the pointer and the spoken lines. A scene's line starts
 * with its caption; `at(share)` waits until that share of the line (and its gap) has been
 * spoken, so the clicks follow the narration, and the next caption never comes before the
 * line of the scene before it has ended (OS-015: each scene lasts as long as its line).
 */
class Take {
  readonly pointer: Pointer;
  private previous: { captionSeconds: number; budgetMs: number } | undefined;

  constructor(
    readonly page: Page,
    readonly timeline: Timeline,
    private readonly narration: Narration,
  ) {
    this.pointer = new Pointer(page, (label) => {
      timeline.pointer(label);
    });
  }

  private budgetMs(id: SceneId): number {
    return Math.round(lineOf(this.narration, id).seconds * 1000) + LINE_GAP_MS;
  }

  private async until(seconds: number): Promise<void> {
    const waitMs = Math.round((seconds - this.timeline.now()) * 1000);
    if (waitMs > 0) await this.page.waitForTimeout(waitMs);
  }

  begin(id: SceneId): void {
    this.timeline.begin(id);
  }

  async caption(): Promise<void> {
    if (this.previous !== undefined) {
      await this.until(this.previous.captionSeconds + this.previous.budgetMs / 1000);
    }
    const id = this.timeline.sceneId();
    await caption(this.page, scene(id).caption);
    this.timeline.captioned();
    this.previous = { captionSeconds: this.timeline.captionSeconds(), budgetMs: this.budgetMs(id) };
  }

  async at(share: number): Promise<void> {
    const id = this.timeline.sceneId();
    await this.until(this.timeline.captionSeconds() + (share * this.budgetMs(id)) / 1000);
  }

  end(): void {
    this.timeline.end();
  }
}

async function sessionCookies(context: BrowserContext): Promise<Cookie[]> {
  return (await context.storageState()).cookies;
}

async function becomes(context: BrowserContext, cookies: Cookie[]): Promise<void> {
  await context.clearCookies();
  await context.addCookies(cookies);
}

async function openIncident(page: Page): Promise<void> {
  await page.goto(`/tickets/${INCIDENT}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(INCIDENT_TITLE);
}

function contextTabs(page: Page) {
  return page.getByRole("region", { name: "Context" }).getByRole("tablist");
}

function recentRuns(page: Page) {
  return page
    .getByRole("complementary", { name: "Work item details" })
    .getByRole("region", { name: "Recent runs" });
}

async function playQueue(take: Take): Promise<void> {
  const { page, pointer } = take;
  take.begin("queue");
  await page.goto("/queues/mine");
  const link = page.getByRole("main").getByRole("link", { name: INCIDENT, exact: true });
  await expect(link).toBeVisible();
  await take.caption();
  await take.at(0.45);
  await pointer.glide(link, "incident in the queue");
  await take.at(0.9);
  await link.click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(INCIDENT_TITLE);
}

async function playAlert(take: Take): Promise<void> {
  const { page, pointer } = take;
  take.begin("alert");
  await expect(contextTabs(page)).not.toContainText("Loading");
  await take.caption();
  await take.at(0.08);
  const summary = page.getByRole("main").getByRole("region", { name: "Summary" });
  const facts = ["Device", "User", "C2", "Mail", "Sandbox"];
  for (const [index, fact] of facts.entries()) {
    await pointer.glide(
      summary.getByRole("button", { name: new RegExp(`^${fact} \\(open the`) }),
      `summary ${fact}`,
    );
    await take.at(0.12 + index * 0.1);
  }
  for (const [index, tab] of ["Endpoint", "Network"].entries()) {
    await pointer.glideAndClick(
      contextTabs(page).getByRole("tab", { name: new RegExp(`^${tab}`) }),
      `context tab ${tab}`,
    );
    await take.at(0.75 + index * 0.15);
  }
}

async function playActivity(take: Take): Promise<void> {
  const { page } = take;
  take.begin("activity");
  await take.caption();
  await smoothScrollTo(page.getByRole("region", { name: "Activity" }));
  await take.at(0.9);
}

async function playAction(take: Take): Promise<void> {
  const { page, pointer } = take;
  take.begin("action");
  await smoothScrollTo(page.getByRole("heading", { level: 1 }));
  await take.caption();
  await take.at(0.08);
  await pointer.glideAndClick(
    page
      .getByRole("region", { name: "Actions", exact: true })
      .getByRole("list", { name: "Suggested actions" })
      .getByRole("button", { name: new RegExp(`^${PURGE}`) }),
    "suggested purge",
  );
  const run = page.getByRole("region", { name: `Run: ${PURGE}` });
  await expect(run).toContainText("High risk");
  await take.at(0.25);
  await pointer.glideAndClick(
    run.getByRole("button", { name: "Preview targets (dry run)" }),
    "dry run",
  );
  const preview = run.getByRole("region", { name: "Dry-run preview" });
  await expect(preview).toContainText("The run would affect 2 targets");
  await pointer.glide(preview, "dry-run preview");
  await take.at(0.6);
  await pointer.glideAndClick(
    run.getByRole("checkbox", { name: /I reviewed the 2 targets/ }),
    "reviewed the targets",
  );
  await take.at(0.7);
  await pointer.glideAndClick(
    run.getByRole("button", { name: "Request approval" }),
    "request approval",
  );
  await expect(run).toContainText("Approval requested");
  await pointer.glideAndClick(
    run.getByRole("button", { name: "Close", exact: true }),
    "close the run",
  );
  const waiting = recentRuns(page)
    .getByRole("listitem")
    .filter({ hasText: "Waiting for approval" })
    .first();
  await expect(waiting).toBeVisible();
  await pointer.glide(waiting, "run waiting for approval");
  await take.at(0.95);
}

async function playApproval(take: Take, analyst: Cookie[], approver: Cookie[]): Promise<void> {
  const { page, pointer } = take;
  take.begin("approval");
  const analystNow = await sessionCookies(page.context());
  await becomes(page.context(), approver);
  await page.goto("/approvals");
  const item = page
    .getByRole("region", { name: "Waiting for a decision" })
    .getByRole("article")
    .filter({ hasText: PURGE })
    .filter({ hasText: INCIDENT })
    .first();
  await expect(item).toBeVisible();
  await take.caption();
  await pointer.glide(item, "approval request");
  await take.at(0.25);
  const note = item.getByRole("textbox", { name: /^Note/ });
  await pointer.glideAndClick(note, "approval note");
  await note.pressSequentially("Both mailboxes.", { delay: TYPING_DELAY_MS });
  await pointer.glideAndClick(item.getByRole("button", { name: /^Approve/ }), "approve");
  await expect(page.getByRole("status").filter({ hasText: "You approved" })).toBeVisible();
  await take.at(0.55);

  await becomes(page.context(), analystNow.length > 0 ? analystNow : analyst);
  await openIncident(page);
  const approved = recentRuns(page)
    .getByRole("listitem")
    .filter({ hasText: "approved by msteiner" })
    .first();
  await expect(approved).toContainText(PURGE);
  await reveal(page, approved, "approved run");
  await expect(approved).toContainText("Succeeded", { timeout: RUN_FINISHED_MS });
  await pointer.glide(approved, "approved run succeeded");
  await take.at(0.95);
}

async function playProvenance(take: Take): Promise<void> {
  const { page, pointer } = take;
  take.begin("provenance");
  await smoothScrollTo(page.getByRole("region", { name: "Context" }));
  await take.caption();
  await pointer.glideAndClick(
    contextTabs(page).getByRole("tab", { name: /^Network/ }),
    "context tab Network",
  );
  const panel = page.getByRole("region", { name: "Context" }).getByRole("tabpanel");
  await pointer.glideAndClick(panel.getByRole("link", { name: /#88/ }).first(), "rule #88");
  const drawer = page.getByRole("complementary", { name: /^Rule #88/ });
  const provenance = drawer.getByRole("region", { name: "Provenance" });
  const requestLink = provenance.getByRole("link", { name: REQUEST });
  await expect(requestLink).toBeVisible();
  await smoothScrollTo(provenance);
  await pointer.glide(requestLink, "provenance request");
  await take.at(0.35);
  await pointer.glideAndClick(requestLink, "open the request");
  const peek = page.getByRole("complementary", { name: "Finance clients to Srv-Finance SMB" });
  await expect(peek).toContainText(REQUEST);
  await take.at(0.5);
  await pointer.glideAndClick(peek.getByRole("link", { name: "Open the page" }), "open the page");
  await expect(page).toHaveURL(new RegExp(`/tickets/${REQUEST}`));
  const reason = page.getByRole("main").getByText(REQUEST_REASON).first();
  await expect(reason).toBeVisible();
  await smoothScrollTo(reason);
  await pointer.glide(reason, "request reason");
  await take.at(0.95);
}

async function playReporting(take: Take): Promise<void> {
  const { page, pointer } = take;
  take.begin("reporting");
  await openIncident(page);
  const rail = page.locator("#ticket-rail-reporting");
  await expect(
    rail.getByText(/Assessment open|Not reportable|submitted|left|Overdue/).first(),
  ).toBeVisible();
  await take.caption();
  await smoothScrollTo(rail);
  const toggle = rail.getByRole("button", { name: /^(Show|Hide)$/ });
  if ((await toggle.getAttribute("aria-expanded")) !== "true") {
    await pointer.glideAndClick(toggle, "show the reporting duty");
  }
  const card = rail.getByRole("region", { name: "Reporting duty" });
  for (const regime of ["FINMA", "BACS", "DORA"]) {
    await expect(card.getByRole("article", { name: new RegExp(regime) })).toBeVisible();
  }
  await take.at(0.35);
  const finma = card.getByRole("article", { name: /FINMA/ });
  await pointer.glideAndClick(finma.getByRole("button", { name: "Show details" }), "FINMA details");
  await expect(finma).toContainText("KNOTS suggests the duty applies.");
  await pointer.glide(
    finma.getByText("KNOTS suggests the duty applies.").first(),
    "FINMA suggestion",
  );
  await take.at(0.95);
}

async function playEnd(take: Take): Promise<void> {
  take.begin("end");
  await take.caption();
  await take.at(1);
  take.end();
}

/**
 * The README's demo video (OS-013, OS-015), played on a freshly reset isolated stack:
 * R. Keller works SEC-INC-48213, M. Steiner approves the purge, then rule #88's provenance
 * and the reporting clocks, each scene as long as its spoken line. Both people sign in
 * first in windows that are not recorded, so the identity provider never appears; the
 * recorded window takes each person's session by its cookies, so the take is one
 * continuous file of the page alone (no browser chrome, no address bar). After the take,
 * the narration track is laid out on the take's own timeline and encoded to Opus.
 */
async function recordTheDemoVideo({ browser }: { browser: Browser }): Promise<void> {
  const narration = readNarration(NARRATION_DIR);
  const analystWindow = await signIn(browser, "rkeller");
  const approverWindow = await signIn(browser, "msteiner");
  const analyst = await sessionCookies(analystWindow);
  const approver = await sessionCookies(approverWindow);
  await analystWindow.close();
  await approverWindow.close();

  rmSync(RAW_DIR, { recursive: true, force: true });
  mkdirSync(RAW_DIR, { recursive: true });
  const context = await browser.newContext({
    ...CONTEXT_OPTIONS,
    viewport: VIDEO_SIZE,
    recordVideo: { dir: RAW_DIR, size: VIDEO_SIZE },
  });
  context.setDefaultTimeout(20_000);
  context.setDefaultNavigationTimeout(30_000);
  await context.addCookies(analyst);
  const page = await context.newPage();
  const timeline = new Timeline(Date.now());
  const take = new Take(page, timeline, narration);
  await addOverlay(page);

  await playQueue(take);
  await playAlert(take);
  await playActivity(take);
  await playAction(take);
  await playApproval(take, analyst, approver);
  await playProvenance(take);
  await playReporting(take);
  await playEnd(take);

  const video = page.video();
  await context.close();
  if (video === null) throw new Error("the recording context made no video");
  copyFileSync(await video.path(), TAKE_FILE);

  const scenes = timeline.scenes();
  const first = scenes[0];
  const last = scenes[scenes.length - 1];
  if (first === undefined || last === undefined) throw new Error("the take has no scenes");
  const takeSeconds = last.endSeconds - first.startSeconds;
  const track = await encodeNarration(
    browser,
    NARRATION_DIR,
    narration,
    scenes.map((mark) => ({ id: mark.id, atSeconds: mark.captionSeconds })),
    last.endSeconds + 1,
  );
  writeFileSync(NARRATION_TRACK_FILE, opusWebm(track));
  const pointers = timeline.pointers();
  writeFileSync(TIMELINE_FILE, `${JSON.stringify({ takeSeconds, scenes, pointers }, null, 2)}\n`);
  process.stdout.write(
    `demo video: ${scenes.length} scenes, ${pointers.length} pointer marks, ${takeSeconds.toFixed(1)} s\n`,
  );
  expect(takeSeconds).toBeGreaterThanOrEqual(MIN_TAKE_SECONDS);
  expect(takeSeconds).toBeLessThanOrEqual(MAX_TAKE_SECONDS);
}

test("the demo video of the README (OS-013, OS-015)", recordTheDemoVideo);
