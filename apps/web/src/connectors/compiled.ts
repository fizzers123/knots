type Json = unknown;

function record(value: Json): Record<string, Json> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, Json>)
    : undefined;
}

function text(value: Json): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function texts(value: Json): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function number(value: Json): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/** A template as it was written (`Template.source()`): literal text and `{{ ref | filter }}`. */
export function templateSource(value: Json): string | undefined {
  const parts = record(value)?.parts;
  if (!Array.isArray(parts)) return undefined;
  let out = "";
  for (const raw of parts) {
    const part = record(raw);
    if (part === undefined) return undefined;
    if (part.kind === "literal") {
      const literal = text(part.text);
      if (literal === undefined) return undefined;
      out += literal;
    } else if (part.kind === "placeholder") {
      const ref = texts(part.ref);
      if (ref.length === 0) return undefined;
      const filter = text(part.filter);
      out += filter === undefined ? `{{ ${ref.join(".")} }}` : `{{ ${ref.join(".")} | ${filter} }}`;
    } else {
      return undefined;
    }
  }
  return out;
}

export type PagingView =
  | { strategy: "none" }
  | { strategy: "next_link"; keep: string[] }
  | { strategy: "skip_top"; skip: string; top: string };

export interface RequestView {
  name: string;
  effect: "read" | "write";
  method: string;
  /** The path template below the base path, shown as `…<path>`. */
  path: string;
  query: { name: string; template: string }[];
  headers: string[];
  /** Body field names, or `template` for a whole-body template. */
  body:
    | { kind: "none" }
    | { kind: "template"; template: string }
    | { kind: "fields"; fields: string[] };
  paging: PagingView;
  /** `envelope` (items field and next link field) or `model`. */
  response:
    | { kind: "envelope"; itemsField: string; nextLinkField: string | undefined }
    | { kind: "model"; model: string }
    | { kind: "none" };
  idempotency:
    { kind: "none" } | { kind: "header"; header: string } | { kind: "body"; pointer: string };
  nativeDryRun: boolean;
  /** Who uses it: `health`, `events`, `inventory`, an action id or a query kind. */
  usedBy: string[];
}

/**
 * One mapped field. A constant carries no value: it is definition content, but the page
 * never needs it, since the field name says what is set.
 */
export type FieldMappingView =
  | { field: string; kind: "pointer"; pointer: string }
  | { field: string; kind: "from"; pointer: string; drop: string[] }
  | { field: string; kind: "const" };

export interface RecordView {
  /** `events` or `inventory`, of the source or of the connector plan. */
  of: "events" | "inventory";
  request: string;
  target: string;
  fields: FieldMappingView[];
}

export interface ActionView {
  actionId: string;
  kind: "request" | "for_each" | "script";
  requests: string[];
  script: string | undefined;
  dryRunMode: string | undefined;
  riskClass: string | undefined;
  blastRadiusLimit: number | undefined;
  timeoutSeconds: number | undefined;
}

export interface CompiledView {
  id: string | undefined;
  product: string | undefined;
  /** The slot the instance maps to a secret reference: shown as "<slot> (mapped)". */
  auth: { scheme: string; slot: string } | undefined;
  headers: { name: string; template: string }[];
  requests: RequestView[];
  records: RecordView[];
  actions: ActionView[];
  queries: { kind: string; request: string }[];
  limits: { pageSize: number | undefined; maxPages: number | undefined };
}

function paging(value: Json): PagingView {
  const raw = record(value);
  const strategy = text(raw?.strategy);
  if (strategy === "next_link") return { strategy, keep: texts(raw?.keep) };
  if (strategy === "skip_top") {
    return { strategy, skip: text(raw?.skipParam) ?? "", top: text(raw?.topParam) ?? "" };
  }
  return { strategy: "none" };
}

function response(value: Json): RequestView["response"] {
  const raw = record(value);
  const envelope = record(raw?.envelope);
  const items = text(envelope?.itemsField);
  if (items !== undefined) {
    return { kind: "envelope", itemsField: items, nextLinkField: text(envelope?.nextLinkField) };
  }
  const model = text(raw?.model);
  return model === undefined ? { kind: "none" } : { kind: "model", model };
}

function idempotency(value: Json): RequestView["idempotency"] {
  const raw = record(value);
  const header = text(raw?.header);
  if (raw?.kind === "header" && header !== undefined) return { kind: "header", header };
  const pointer = text(raw?.bodyPointer);
  if (raw?.kind === "body" && pointer !== undefined) return { kind: "body", pointer };
  return { kind: "none" };
}

function body(value: Json): RequestView["body"] {
  if (value === null || value === undefined) return { kind: "none" };
  const whole = templateSource(value);
  if (whole !== undefined) return { kind: "template", template: whole };
  const fields = record(value);
  return fields === undefined
    ? { kind: "none" }
    : { kind: "fields", fields: Object.keys(fields).sort() };
}

function templates(value: Json): { name: string; template: string }[] {
  const raw = record(value);
  if (raw === undefined) return [];
  return Object.keys(raw)
    .sort()
    .map((name) => ({ name, template: templateSource(raw[name]) ?? "" }));
}

function request(name: string, value: Json): RequestView | undefined {
  const raw = record(value);
  if (raw === undefined) return undefined;
  const effect = raw.effect;
  const method = text(raw.method);
  const path = templateSource(raw.path);
  if ((effect !== "read" && effect !== "write") || method === undefined || path === undefined) {
    return undefined;
  }
  return {
    name,
    effect,
    method,
    path,
    query: templates(raw.query),
    headers: Object.keys(record(raw.headers) ?? {}).sort(),
    body: body(raw.body),
    paging: paging(raw.paging),
    response: response(raw.response),
    idempotency: idempotency(raw.idempotency),
    nativeDryRun: text(raw.nativeDryRunPointer) !== undefined,
    usedBy: [],
  };
}

function recordView(of: RecordView["of"], value: Json): RecordView | undefined {
  const raw = record(value);
  const requestName = text(raw?.request);
  const mapping = record(raw?.record);
  const fields = record(mapping?.fields);
  if (requestName === undefined || fields === undefined) return undefined;
  const views: FieldMappingView[] = [];
  for (const field of Object.keys(fields).sort()) {
    const spec = record(fields[field]);
    const pointer = text(spec?.pointer);
    if (spec?.kind === "pointer" && pointer !== undefined) {
      views.push({ field, kind: "pointer", pointer });
    } else if (spec?.kind === "from" && pointer !== undefined) {
      views.push({ field, kind: "from", pointer, drop: texts(spec.drop) });
    } else if (spec?.kind === "const") {
      views.push({ field, kind: "const" });
    }
  }
  return { of, request: requestName, target: text(mapping?.target) ?? "", fields: views };
}

function action(actionId: string, value: Json): ActionView | undefined {
  const raw = record(value);
  const kind = raw?.kind;
  if (kind !== "request" && kind !== "for_each" && kind !== "script") return undefined;
  const single = text(raw?.request);
  return {
    actionId,
    kind,
    requests: kind === "script" ? texts(raw?.uses) : single === undefined ? [] : [single],
    script: text(raw?.script),
    dryRunMode: text(raw?.dryRunMode),
    riskClass: text(raw?.riskClass),
    blastRadiusLimit: number(raw?.blastRadiusLimit),
    timeoutSeconds: number(raw?.timeoutSeconds),
  };
}

/**
 * The compiled definition as a view; `undefined` when it is not one.
 *
 * "How KNOTS calls it" (ADR 0018 section 7): the compiled definition of a version
 * (`ConnectorVersionDetail.compiled`, canonical JSON of `plan.CompiledDefinition`) read
 * into a view. The contract types `compiled` as free JSON, so every field is checked here
 * and anything unexpected is left out rather than guessed.
 *
 * What is never shown: a secret or a reference value (a definition names a slot only; the
 * instance maps it, CF-053), and the instance's base URL (instance configuration, CG2). A
 * path is shown below the definition's base path as `…/alerts_v2`; the base path itself is
 * not repeated outside the read-only YAML.
 */
export function readCompiled(value: Json): CompiledView | undefined {
  const raw = record(value);
  const requests = record(raw?.requests);
  if (raw === undefined || requests === undefined) return undefined;
  const auth = record(raw.auth);
  const scheme = text(auth?.scheme);
  const slot = text(auth?.slot);
  const byName = new Map<string, RequestView>();
  for (const name of Object.keys(requests).sort()) {
    const view = request(name, requests[name]);
    if (view !== undefined) byName.set(name, view);
  }
  const markUse = (name: string | undefined, by: string) => {
    const found = name === undefined ? undefined : byName.get(name);
    if (found !== undefined && !found.usedBy.includes(by)) found.usedBy.push(by);
  };
  const records: RecordView[] = [];
  const actions: ActionView[] = [];
  const queries: { kind: string; request: string }[] = [];
  for (const plan of [record(raw.source), record(raw.connector)]) {
    if (plan === undefined) continue;
    markUse(text(plan.health), "health");
    for (const part of ["events", "inventory"] as const) {
      const view = recordView(part, plan[part]);
      if (view !== undefined && !records.some((r) => r.of === part && r.request === view.request)) {
        records.push(view);
        markUse(view.request, part);
      }
    }
  }
  const connector = record(raw.connector);
  const declared = record(connector?.actions) ?? {};
  for (const actionId of Object.keys(declared).sort()) {
    const view = action(actionId, declared[actionId]);
    if (view === undefined) continue;
    actions.push(view);
    for (const name of view.requests) markUse(name, actionId);
  }
  const declaredQueries = record(connector?.queries) ?? {};
  for (const kind of Object.keys(declaredQueries).sort()) {
    const name = text(declaredQueries[kind]);
    if (name === undefined) continue;
    queries.push({ kind, request: name });
    markUse(name, kind);
  }
  const limits = record(raw.limits);
  return {
    id: text(raw.id),
    product: text(raw.product),
    auth: scheme !== undefined && slot !== undefined ? { scheme, slot } : undefined,
    headers: templates(raw.headers),
    requests: [...byName.values()],
    records,
    actions,
    queries,
    limits: { pageSize: number(limits?.pageSize), maxPages: number(limits?.maxPages) },
  };
}

/** The request the signal intake reads events with (the flow page's input line). */
export function eventsRequest(view: CompiledView): RequestView | undefined {
  const events = view.records.find((r) => r.of === "events");
  return events === undefined ? undefined : view.requests.find((r) => r.name === events.request);
}

/** `connectors/<id>/actions/x.py` → `connectors/<id>/actions/test_x.py`. */
export function scriptTestPath(scriptPath: string): string | undefined {
  const match = /^(connectors\/[a-z][a-z0-9_-]{1,63}\/actions\/)([a-z][a-z0-9_]{0,63}\.py)$/.exec(
    scriptPath,
  );
  return match === null ? undefined : `${match[1] ?? ""}test_${match[2] ?? ""}`;
}
