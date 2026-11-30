import { schemas, type FirewallChangeCreate } from "@vibesoar/contracts-ts";

import type { MessageParams } from "../i18n";

export type ChangeKind = "narrow" | "modify" | "disable";
/** In the order the form offers them; `disable` is shown as "Remove (disable)". */
export const CHANGE_KINDS: readonly ChangeKind[] = ["narrow", "modify", "disable"];

export type ProposalField =
  "sourceTicketId" | "sourceAddresses" | "destinationAddresses" | "services" | "reasonMd";

export interface FieldError {
  key: string;
  params?: MessageParams;
}

export type ProposalErrors = Partial<Record<ProposalField, FieldError>>;

export interface ProposalValues {
  sourceTicketId: string;
  kind: ChangeKind;
  /** One address object per line: `Name 192.0.2.128/28`. */
  sourceAddresses: string;
  destinationAddresses: string;
  /** Service names separated by commas or spaces: `SMB, HTTPS`. */
  services: string;
  reasonMd: string;
}

export interface AddressObject {
  name: string;
  network: string;
}

export interface RuleLists {
  sourceAddresses: readonly AddressObject[];
  destinationAddresses: readonly AddressObject[];
  services: readonly string[];
}

export const REASON_MAX = 2000;
const MAX_ITEMS = 50;
const TICKET_ID = /^[A-Z]{2,4}-[A-Z]{3}-[0-9]{1,9}$/;
const ADDRESS_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,78}$/;
const SERVICE_NAME = /^[A-Z][A-Z0-9_-]{0,31}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** The rule's lists as the form's text, so a change starts from what the rule allows. */
export function formatAddresses(objects: readonly AddressObject[]): string {
  return objects.map((o) => `${o.name} ${o.network}`).join("\n");
}

export function initialValues(rule: RuleLists, sourceTicketId: string): ProposalValues {
  return {
    sourceTicketId,
    kind: "narrow",
    sourceAddresses: formatAddresses(rule.sourceAddresses),
    destinationAddresses: formatAddresses(rule.destinationAddresses),
    services: rule.services.join(", "),
    reasonMd: "",
  };
}

/** True for `a.b.c.d/n` with zero host bits, or a plain IPv6 CIDR (the server checks it). */
export function isNetwork(value: string): boolean {
  const [address, prefix, ...rest] = value.split("/");
  if (address === undefined || prefix === undefined || rest.length > 0) return false;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  const bits = Number(prefix);
  if (IPV4.test(address)) {
    if (bits > 32) return false;
    const octets = address.split(".").map(Number);
    const number = octets.reduce((acc, octet) => acc * 256 + octet, 0);
    const host = 2 ** (32 - bits);
    return number % host === 0;
  }
  return address.includes(":") && /^[0-9a-fA-F:]+$/.test(address) && bits <= 128;
}

/** The address objects of a text area, or the key of what is wrong with it. */
export function parseAddresses(text: string): AddressObject[] | FieldError {
  const objects: AddressObject[] = [];
  const lines = text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
  if (lines.length > MAX_ITEMS) {
    return { key: "firewall.propose.error.tooMany", params: { max: MAX_ITEMS } };
  }
  for (const [index, line] of lines.entries()) {
    const [name, network, ...rest] = line.split(/\s+/);
    if (name === undefined || network === undefined || rest.length > 0) {
      return { key: "firewall.propose.error.addressLine", params: { line: index + 1 } };
    }
    if (!ADDRESS_NAME.test(name)) {
      return { key: "firewall.propose.error.addressName", params: { line: index + 1 } };
    }
    if (!isNetwork(network)) {
      return { key: "firewall.propose.error.network", params: { line: index + 1 } };
    }
    objects.push({ name, network });
  }
  const names = objects.map((o) => o.name);
  if (new Set(names).size !== names.length) return { key: "firewall.propose.error.duplicate" };
  return objects;
}

export function parseServices(text: string): string[] | FieldError {
  const services = text
    .split(/[\s,]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => s !== "");
  if (services.length > MAX_ITEMS) {
    return { key: "firewall.propose.error.tooMany", params: { max: MAX_ITEMS } };
  }
  const wrong = services.find((s) => !SERVICE_NAME.test(s));
  if (wrong !== undefined) return { key: "firewall.propose.error.service" };
  return [...new Set(services)];
}

function isError<T>(value: T | FieldError): value is FieldError {
  return typeof value === "object" && value !== null && "key" in value;
}

function same(a: readonly AddressObject[], b: readonly AddressObject[]): boolean {
  const key = (list: readonly AddressObject[]) =>
    list
      .map((o) => `${o.name}|${o.network}`)
      .sort()
      .join(",");
  return key(a) === key(b);
}

export interface Checked {
  errors: ProposalErrors;
  body: FirewallChangeCreate | undefined;
}

/**
 * "Propose a change" to a firewall rule (FT-010): the form's values, its checks and the
 * request body of `previewFirewallChange` / `createFirewallChange`. The server checks
 * everything again (a narrowing must narrow, services must be known, the caller must work
 * the source ticket); these checks spare a round trip and keep a body the contract rejects
 * from leaving the browser.
 *
 * The body for rule `ruleId`, or the errors per field. Only the lists that differ from the
 * rule are sent, so a narrowing of the sources leaves the services alone.
 */
export function checkProposal(ruleId: string, rule: RuleLists, values: ProposalValues): Checked {
  const errors: ProposalErrors = {};
  const ticketId = values.sourceTicketId.trim().toUpperCase();
  if (ticketId === "") errors.sourceTicketId = { key: "firewall.propose.error.ticketRequired" };
  else if (!TICKET_ID.test(ticketId)) {
    errors.sourceTicketId = { key: "firewall.propose.error.ticketInvalid" };
  }
  const reason = values.reasonMd.trim();
  if (reason === "") errors.reasonMd = { key: "firewall.propose.error.reasonRequired" };
  else if (reason.length > REASON_MAX) {
    errors.reasonMd = { key: "firewall.propose.error.reasonTooLong", params: { max: REASON_MAX } };
  }
  const body: FirewallChangeCreate = {
    sourceTicketId: ticketId,
    ruleId,
    kind: values.kind,
    reasonMd: reason,
  };
  if (values.kind !== "disable") {
    const sources = parseAddresses(values.sourceAddresses);
    const destinations = parseAddresses(values.destinationAddresses);
    const services = parseServices(values.services);
    if (isError(sources)) errors.sourceAddresses = sources;
    else if (sources.length === 0) errors.sourceAddresses = { key: "firewall.propose.error.empty" };
    else if (!same(sources, rule.sourceAddresses)) body.sourceAddresses = sources;
    if (isError(destinations)) errors.destinationAddresses = destinations;
    else if (destinations.length === 0) {
      errors.destinationAddresses = { key: "firewall.propose.error.empty" };
    } else if (!same(destinations, rule.destinationAddresses)) {
      body.destinationAddresses = destinations;
    }
    if (isError(services)) errors.services = services;
    else if (services.length === 0) errors.services = { key: "firewall.propose.error.empty" };
    else if ([...services].sort().join(",") !== [...rule.services].sort().join(",")) {
      body.services = services;
    }
    const unchanged =
      body.sourceAddresses === undefined &&
      body.destinationAddresses === undefined &&
      body.services === undefined;
    if (unchanged && Object.keys(errors).length === 0) {
      errors.sourceAddresses = { key: "firewall.propose.error.noChange" };
    }
  }
  if (Object.keys(errors).length > 0) return { errors, body: undefined };
  if (!schemas.CreateFirewallChangeBody.safeParse(body).success) {
    return { errors: { reasonMd: { key: "firewall.propose.error.invalid" } }, body: undefined };
  }
  return { errors, body };
}

/** The text of a failed proposal or preview (a `details.reason` from the API, if known). */
export function errorKey(status: number, reason: string | undefined): string {
  if (reason !== undefined && REASONS.has(reason)) return `firewall.propose.reason.${reason}`;
  if (status === 403 || status === 404) return "firewall.propose.error.forbidden";
  if (status === 422) return "firewall.propose.error.invalid";
  return "firewall.propose.error.failed";
}

const REASONS: ReadonlySet<string> = new Set([
  "not_narrowing",
  "no_change",
  "unknown_service",
  "address_object_renamed",
]);
