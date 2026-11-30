import type { APIResponse, Browser, BrowserContext, Page } from "@playwright/test";

import { API_URL } from "../src/env";
import { activateRole, ROLE_LABELS, roleState } from "../src/roles";
import type { Json, JsonObject } from "./plan";
import { answerKeycloak, signIn, type Login, isLogin, saveSession } from "./session";

/**
 * Roles the stories need beyond what a person starts with (LV-040 R1, R8): P. Frei leads
 * the SOC and is in the incident responders' approver list; R. Keller approves high-risk
 * actions as incident responder. Activated through the web app when the person first acts.
 * M. Steiner stays approver for the operators (the auditor works alone, R3).
 */
export const STORY_ROLES: Partial<Record<Login, readonly string[]>> = {
  pfrei: ["incident_responder", "soc_lead"],
  rkeller: ["incident_responder"],
};

/** One line for the audit trail, naming the story the person works on (no client data). */
export function justification(story: string, role: string): string {
  const text = `Demo story ${story}: works it as ${ROLE_LABELS[role] ?? role} (operator rehearsal)`;
  return text.slice(0, 200);
}

export interface Me {
  id: string;
  roles: string[];
  groupIds: string[];
}

export interface TicketView {
  id: string;
  type: string;
  title: string;
  state: string;
  priority: string;
  classification: string;
  assignmentGroupId: string | null;
  assigneeId: string | null;
  requesterId: string | null;
  parentId: string | null;
  tags: string[];
}

export interface ActivityView {
  kind: string;
  actorId: string | null;
  textMd: string;
}

export interface RunView {
  id: string;
  actionId: string;
  dryRun: boolean;
  status: string;
  requestedBy: string;
  approvedBy: string | null;
}

export interface ObligationView {
  regimeId: string;
  applies: boolean | null;
  decidedBy: string | null;
  submissions: { ruleId: string; authorityReference: string }[];
}

function obj(value: Json | undefined): JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

function str(value: Json | undefined): string | null {
  return typeof value === "string" ? value : null;
}

function strs(value: Json | undefined): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

function items(value: Json): Json[] {
  if (Array.isArray(value)) return value;
  const inner = obj(value)["items"];
  return Array.isArray(inner) ? inner : [];
}

/** The body names a code and field names, never record values (API error contract). */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
    where: string,
  ) {
    super(`${where}: HTTP ${status} ${body.slice(0, 300)}`);
  }
}

/** The API's origin guard accepts the API's own origin for cookie sessions. */
const API_ORIGIN_HEADERS = { Origin: API_URL };

async function json(response: APIResponse, where: string): Promise<Json> {
  if (!response.ok()) throw new ApiError(response.status(), await response.text(), where);
  return (await response.json()) as Json;
}

/**
 * The people of an operator run (one signed-in browser window each) and what they read.
 * Reads go through the same API calls the web app makes, with the person's own session,
 * so an operator sees exactly what that person may see. The few writes the web app has
 * no control for yet (`apiWrite`) are named in the report as `via: "api"`.
 */
export class Cast {
  private readonly contexts = new Map<Login, BrowserContext>();
  private readonly pages = new Map<Login, Page>();
  private readonly mes = new Map<Login, Me>();

  /**
   * The story the engine works on now; it names the role activations' justification, also
   * for a parent's steps.
   */
  story = "the demo day";

  constructor(private readonly browser: Browser) {}

  async context(login: string): Promise<BrowserContext> {
    if (!isLogin(login)) throw new Error(`${login} has no login in the demo realm`);
    const known = this.contexts.get(login);
    if (known !== undefined) return known;
    const fresh = await signIn(this.browser, login);
    this.contexts.set(login, fresh);
    await this.ensureRoles(login, fresh);
    return fresh;
  }

  /**
   * Switches on the roles the stories need (STORY_ROLES) in the web app, with a step-up
   * where the role asks for one, and saves the rotated session. Nothing if they are on.
   */
  private async ensureRoles(login: Login, context: BrowserContext): Promise<void> {
    const wanted = STORY_ROLES[login] ?? [];
    const state = await roleState(context.request);
    const missing = wanted.filter((role) => !state.active.includes(role));
    if (missing.length === 0) return;
    const page = await context.newPage();
    try {
      await page.goto("/");
      for (const role of missing) {
        await activateRole(page, role, {
          justification: justification(this.story, role),
          reauthenticate: (p) => answerKeycloak(p, login),
        });
      }
      await saveSession(context, login);
    } finally {
      await page.close();
    }
    this.mes.delete(login);
  }

  /** The person's one window; reused for every step, like a person's open tab. */
  async page(login: string): Promise<Page> {
    if (!isLogin(login)) throw new Error(`${login} has no login in the demo realm`);
    const known = this.pages.get(login);
    if (known !== undefined && !known.isClosed()) return known;
    const page = await (await this.context(login)).newPage();
    this.pages.set(login, page);
    return page;
  }

  async keep(login: string): Promise<void> {
    if (isLogin(login)) await saveSession(await this.context(login), login);
  }

  async get(login: string, path: string): Promise<Json> {
    const context = await this.context(login);
    return json(await context.request.get(`${API_URL}/api/v1${path}`), `GET ${path} as ${login}`);
  }

  /** `null` when the person may not read it (403) or it does not exist (404). */
  async maybe(login: string, path: string): Promise<Json | null> {
    const context = await this.context(login);
    const response = await context.request.get(`${API_URL}/api/v1${path}`);
    if (response.status() === 403 || response.status() === 404) return null;
    return json(response, `GET ${path} as ${login}`);
  }

  /** A write the web app offers no control for (reported as `via: "api"`). */
  async apiWrite(
    login: string,
    method: "POST" | "PATCH",
    path: string,
    data: JsonObject,
  ): Promise<Json> {
    const context = await this.context(login);
    const url = `${API_URL}/api/v1${path}`;
    const headers = API_ORIGIN_HEADERS;
    const response =
      method === "POST"
        ? await context.request.post(url, { data, headers })
        : await context.request.patch(url, { data, headers });
    return json(response, `${method} ${path} as ${login}`);
  }

  async me(login: string): Promise<Me> {
    if (!isLogin(login)) throw new Error(`${login} has no login in the demo realm`);
    const known = this.mes.get(login);
    if (known !== undefined) return known;
    const user = obj(obj(await this.get(login, "/me"))["user"]);
    const me = {
      id: str(user["id"]) ?? login,
      roles: strs(user["roles"]),
      groupIds: strs(user["groupIds"]),
    };
    this.mes.set(login, me);
    return me;
  }

  async ticket(login: string, id: string): Promise<TicketView | null> {
    const raw = await this.maybe(login, `/tickets/${id}`);
    if (raw === null) return null;
    const t = obj(raw);
    return {
      id: str(t["id"]) ?? id,
      type: str(t["type"]) ?? "",
      title: str(t["title"]) ?? "",
      state: str(t["state"]) ?? "",
      priority: str(t["priority"]) ?? "",
      classification: str(t["classification"]) ?? "",
      assignmentGroupId: str(t["assignmentGroupId"]),
      assigneeId: str(t["assigneeId"]),
      requesterId: str(t["requesterId"]),
      parentId: str(t["parentId"]),
      tags: strs(t["tags"]),
    };
  }

  async activity(login: string, id: string): Promise<ActivityView[]> {
    const all: ActivityView[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < 20; page += 1) {
      const query: string =
        cursor === null ? "?limit=200" : `?limit=200&cursor=${encodeURIComponent(cursor)}`;
      const raw = obj(await this.get(login, `/tickets/${id}/activity${query}`));
      for (const entry of items(raw)) {
        const e = obj(entry);
        all.push({
          kind: str(e["kind"]) ?? "",
          actorId: str(e["actorId"]),
          textMd: str(e["textMd"]) ?? "",
        });
      }
      cursor = str(raw["nextCursor"]);
      if (cursor === null) break;
    }
    return all;
  }

  async runs(login: string, id: string): Promise<RunView[]> {
    return items(await this.get(login, `/tickets/${id}/action-runs`)).map((entry) => {
      const r = obj(entry);
      return {
        id: str(r["id"]) ?? "",
        actionId: str(r["actionId"]) ?? "",
        dryRun: r["dryRun"] === true,
        status: str(r["status"]) ?? "",
        requestedBy: str(r["requestedBy"]) ?? "",
        approvedBy: str(r["approvedBy"]),
      };
    });
  }

  async obligations(login: string, id: string): Promise<ObligationView[]> {
    const raw = await this.maybe(login, `/tickets/${id}/reporting`);
    if (raw === null) return [];
    return items(raw).map((entry) => {
      const o = obj(entry);
      const assessment = obj(o["assessment"]);
      const status = str(assessment["status"]);
      return {
        regimeId: str(o["regimeId"]) ?? "",
        applies: status === "applies" ? true : status === "not_applicable" ? false : null,
        decidedBy: str(assessment["decidedBy"]),
        submissions: (Array.isArray(o["submissions"]) ? o["submissions"] : []).map((s) => ({
          ruleId: str(obj(s)["ruleId"]) ?? "",
          authorityReference: str(obj(s)["authorityReference"]) ?? "",
        })),
      };
    });
  }

  async close(): Promise<void> {
    for (const context of this.contexts.values()) await context.close();
    this.contexts.clear();
    this.pages.clear();
  }
}
