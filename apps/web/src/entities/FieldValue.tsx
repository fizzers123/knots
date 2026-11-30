import { EntityKind, type EntityMaskedField } from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";

import { humanize } from "../actions/params";
import { useLocale, useT, type Locale, type Translate } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { isEntityId } from "./drawerState";
import styles from "./EntityPanel.module.css";
import { formatDate, formatDateTime, formatValue } from "./format";
import { messages } from "./messages";
import { EntityLink, WorkItemLink } from "./navigation";

const KNOWN: ReadonlySet<string> = new Set(Object.keys(messages.en));
const KINDS: ReadonlySet<string> = new Set(Object.values(EntityKind));

/** Keys whose value is a user id: shown as a link with the person's display name. */
const USER_KEYS: ReadonlySet<string> = new Set([
  "userId",
  "dataOwnerId",
  "businessOwnerId",
  "ownerId",
  "managerId",
  "lineManagerId",
  "loggedOnUser",
  "requestedBy",
  "createdBy",
  "approverId",
]);

const USER_ID = /^[a-z][a-z0-9_.-]{1,63}$/;
const TICKET_ID = /^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$/;
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const MAX_DEPTH = 2;
const ATTRIBUTES_PREFIX = "attributes.";
const NOTHING_MASKED: ReadonlySet<string> = new Set();

/**
 * The attribute paths the entity's `maskedFields` names (`attributes.push.pushedAt` reads
 * as `push.pushedAt`), for {@link FieldValue}'s `masked` (NFR-07, AN-109).
 */
export function maskedAttributes(maskedFields: readonly EntityMaskedField[]): ReadonlySet<string> {
  return new Set(maskedFields.map((field) => field.slice(ATTRIBUTES_PREFIX.length)));
}

/**
 * The catalog label of a field, else the key humanised. `humanize` is a deep import of a
 * pure helper, because the actions index imports this feature (no cycle).
 */
export function fieldLabel(t: Translate, key: string): string {
  const catalogKey = `entities.field.${key}`;
  return KNOWN.has(catalogKey) ? t(catalogKey) : humanize(key);
}

/** A `kind:key` reference to an entity of a kind the contract knows. */
function entityRef(value: string): boolean {
  return isEntityId(value) && KINDS.has(value.slice(0, value.indexOf(":")));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The side peek over the drawer's page, keeping the entity trail, so the peek and the
 * work item's page offer "Back to …" (as provenance does); the page from the entity page.
 */
function TicketRef({ ticketId }: { ticketId: string }) {
  return <WorkItemLink ticketId={ticketId} className={styles.ticketLink} />;
}

function scalar(name: string, value: unknown, locale: Locale, t: Translate): ReactNode {
  if (typeof value === "string") {
    if (DATE_TIME.test(value)) {
      return <time dateTime={value}>{formatDateTime(value, locale)}</time>;
    }
    if (DATE.test(value)) {
      return <time dateTime={value}>{formatDate(value, locale)}</time>;
    }
    if (TICKET_ID.test(value)) return <TicketRef ticketId={value} />;
    if (entityRef(value)) return <EntityLink entityId={value} />;
    if (USER_KEYS.has(name) && USER_ID.test(value)) {
      return <EntityLink entityId={`user:${value}`} />;
    }
  }
  return formatValue(value, locale, t);
}

/** `{ name, network }` (an address object) reads as "Office-Clients-Net (192.0.2.0/24)". */
function compactObject(value: Record<string, unknown>): string | undefined {
  const keys = Object.keys(value);
  const name = value.name;
  const detail = value.network ?? value.value ?? value.port;
  if (
    keys.length === 2 &&
    typeof name === "string" &&
    (typeof detail === "string" || typeof detail === "number")
  ) {
    return `${name} (${String(detail)})`;
  }
  return undefined;
}

/**
 * The "Fields" of an entity, readable: labels from the catalog (`entities.field.<key>`,
 * else the key humanised: "osVersion" -> "OS version"), times in Europe/Zurich, numbers
 * in the reader's locale, entity ids and user ids as links that show display names,
 * nested objects as nested lists instead of JSON. Values are API data: text only.
 *
 * `path` is the field's dotted path in the attributes; a path in `masked` (the entity's
 * `maskedFields`, AN-109) shows the CID placeholder, never the value the API sent: a
 * withheld time arrives as `null` and must not read as empty.
 */
export function FieldValue({
  name,
  value,
  depth = 0,
  path = name,
  masked = NOTHING_MASKED,
}: {
  name: string;
  value: unknown;
  depth?: number;
  path?: string;
  masked?: ReadonlySet<string>;
}) {
  const t = useT();
  const locale = useLocale();
  if (masked.has(path)) return <CidPlaceholder />;
  if (Array.isArray(value)) {
    if (value.length === 0) return <>{t("entities.value.empty")}</>;
    if (value.every((item) => !isRecord(item) && !Array.isArray(item))) {
      return (
        <span className={styles.inlineList}>
          {value.map((item, positionSinceValuesMayRepeat) => (
            <span key={positionSinceValuesMayRepeat}>{scalar(name, item, locale, t)}</span>
          ))}
        </span>
      );
    }
    if (depth >= MAX_DEPTH) return <code>{JSON.stringify(value)}</code>;
    return (
      <ul className={styles.nestedList}>
        {value.map((item, index) => (
          <li key={index}>
            <FieldValue name={name} value={item} depth={depth + 1} path={path} masked={masked} />
          </li>
        ))}
      </ul>
    );
  }
  if (isRecord(value)) {
    const compact = compactObject(value);
    if (compact !== undefined) return <>{compact}</>;
    if (depth >= MAX_DEPTH) return <code>{JSON.stringify(value)}</code>;
    const entries = Object.entries(value);
    if (entries.length === 0) return <>{t("entities.value.empty")}</>;
    return (
      <dl className={styles.nestedFields}>
        {entries.map(([key, inner]) => (
          <div key={key}>
            <dt>{fieldLabel(t, key)}</dt>
            <dd>
              <FieldValue
                name={key}
                value={inner}
                depth={depth + 1}
                path={`${path}.${key}`}
                masked={masked}
              />
            </dd>
          </div>
        ))}
      </dl>
    );
  }
  return <>{scalar(name, value, locale, t)}</>;
}
