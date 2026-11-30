import { readFileSync } from "node:fs";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

function isObject(value: Json | undefined): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(where: string, what: string): never {
  throw new Error(`live plan: ${where} ${what}`);
}

function object(value: Json | undefined, where: string): JsonObject {
  if (!isObject(value)) fail(where, "is not an object");
  return value;
}

function text(value: Json | undefined, where: string): string {
  if (typeof value !== "string") fail(where, "is not a string");
  return value;
}

function optText(value: Json | undefined, where: string): string | null {
  return value === null || value === undefined ? null : text(value, where);
}

function int(value: Json | undefined, where: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) fail(where, "is not an integer");
  return value;
}

function list(value: Json | undefined, where: string): Json[] {
  if (!Array.isArray(value)) fail(where, "is not a list");
  return value;
}

function texts(value: Json | undefined, where: string): string[] {
  return list(value, where).map((v, i) => text(v, `${where}[${i}]`));
}

/** One step of a story or of an extra's history, as the plan writes it (camelCase). */
export class Step {
  constructor(
    readonly action: string,
    readonly actor: string,
    readonly afterSeconds: number,
    readonly fields: JsonObject,
  ) {}

  /** The same step done by someone else. */
  as(actor: string): Step {
    return new Step(this.action, actor, this.afterSeconds, this.fields);
  }

  str(key: string): string | undefined {
    const value = this.fields[key];
    return typeof value === "string" ? value : undefined;
  }

  bool(key: string): boolean | undefined {
    const value = this.fields[key];
    return typeof value === "boolean" ? value : undefined;
  }

  int(key: string): number | undefined {
    const value = this.fields[key];
    return typeof value === "number" ? value : undefined;
  }

  strs(key: string): string[] {
    const value = this.fields[key];
    return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
  }

  obj(key: string): JsonObject {
    const value = this.fields[key];
    return isObject(value) ? value : {};
  }
}

function step(value: Json | undefined, where: string): Step {
  const raw = object(value, where);
  return new Step(
    text(raw["action"], `${where}.action`),
    text(raw["actor"], `${where}.actor`),
    int(raw["afterSeconds"], `${where}.afterSeconds`),
    raw,
  );
}

export interface Target {
  type: string;
  title: string;
  priority: string;
  classification: string;
  team: string | null;
  assignee: string | null;
  parentId: string | null;
  requester: string | null;
}

export interface PlanItem {
  position: number;
  kind: "history" | "ingest" | "operator" | "operator-extra";
  seedTicketId: string;
  /** The number it must get; `null` for an extra that takes the next free one. */
  ticketId: string | null;
  storyId: string | null;
  creates: string[];
  operators: string[];
  stage: string;
  target: Target;
  steps: Step[];
  /** Extras: the old seed's work item (details, services, due date, ...). */
  definition: JsonObject | null;
  status: string;
  createdTicketId: string | null;
}

export interface Handover {
  team: string;
  author: string;
  notesMd: string;
  items: { ticketId: string; kind: string; note: string }[];
  acknowledgedBy: string | null;
}

export interface Plan {
  generatedAt: string;
  finishedAt: string | null;
  items: PlanItem[];
  handovers: Handover[];
}

const KINDS = ["history", "ingest", "operator", "operator-extra"] as const;

function kind(value: Json | undefined, where: string): PlanItem["kind"] {
  const k = text(value, where);
  const found = KINDS.find((known) => known === k);
  if (found === undefined) fail(where, `has the unknown kind ${k}`);
  return found;
}

function target(value: Json | undefined, where: string): Target {
  const raw = object(value, where);
  return {
    type: text(raw["type"], `${where}.type`),
    title: text(raw["title"], `${where}.title`),
    priority: text(raw["priority"], `${where}.priority`),
    classification: text(raw["classification"], `${where}.classification`),
    team: optText(raw["team"], `${where}.team`),
    assignee: optText(raw["assignee"], `${where}.assignee`),
    parentId: optText(raw["parentId"], `${where}.parentId`),
    requester: optText(raw["requester"], `${where}.requester`),
  };
}

function item(value: Json | undefined, where: string): PlanItem {
  const raw = object(value, where);
  const definition = raw["definition"];
  const def = definition === null || definition === undefined ? null : object(definition, where);
  const steps =
    def === null
      ? list(raw["steps"] ?? [], `${where}.steps`).map((s, i) => step(s, `${where}.steps[${i}]`))
      : list(def["history"] ?? [], `${where}.definition.history`).map((s, i) =>
          step(s, `${where}.definition.history[${i}]`),
        );
  return {
    position: int(raw["position"], `${where}.position`),
    kind: kind(raw["kind"], `${where}.kind`),
    seedTicketId: text(raw["seedTicketId"], `${where}.seedTicketId`),
    ticketId: optText(raw["ticketId"], `${where}.ticketId`),
    storyId: optText(raw["storyId"], `${where}.storyId`),
    creates: texts(raw["creates"] ?? [], `${where}.creates`),
    operators: texts(raw["operators"] ?? [], `${where}.operators`),
    stage: text(raw["stage"], `${where}.stage`),
    target: target(raw["target"], `${where}.target`),
    steps,
    definition: def,
    status: text(raw["status"], `${where}.status`),
    createdTicketId: optText(raw["createdTicketId"], `${where}.createdTicketId`),
  };
}

function handover(value: Json | undefined, where: string): Handover {
  const raw = object(value, where);
  return {
    team: text(raw["team"], `${where}.team`),
    author: text(raw["author"], `${where}.author`),
    notesMd: text(raw["notesMd"], `${where}.notesMd`),
    items: list(raw["items"] ?? [], `${where}.items`).map((v, i) => {
      const entry = object(v, `${where}.items[${i}]`);
      return {
        ticketId: text(entry["ticketId"], `${where}.items[${i}].ticketId`),
        kind: text(entry["kind"], `${where}.items[${i}].kind`),
        note: text(entry["note"] ?? "", `${where}.items[${i}].note`),
      };
    }),
    acknowledgedBy: optText(raw["acknowledgedBy"], `${where}.acknowledgedBy`),
  };
}

/**
 * var/live-plan.json (LV-020, `vibesoar_demo_stories.live.plan.LivePlan`), read and
 * checked field by field: the operators act only on what the plan says. Stories carry
 * their steps; an extra carries the old seed's `definition` with its `history`, which is
 * turned into the same steps here.
 */
export function readPlan(path: string): Plan {
  const raw = object(JSON.parse(readFileSync(path, "utf8")) as Json, "the file");
  return {
    generatedAt: text(raw["generatedAt"], "generatedAt"),
    finishedAt: optText(raw["finishedAt"], "finishedAt"),
    items: list(raw["items"], "items").map((v, i) => item(v, `items[${i}]`)),
    handovers: list(raw["handovers"] ?? [], "handovers").map((v, i) =>
      handover(v, `handovers[${i}]`),
    ),
  };
}

/** The ID the work item of `item` has (or will have) in this world. */
export function ticketOf(item: PlanItem): string | null {
  return item.ticketId ?? item.createdTicketId;
}
