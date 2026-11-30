import createDOMPurify, { type Config } from "dompurify";

/**
 * Same tags as `vibesoar_markdown.sanitize.ALLOWED_TAGS`. No svg, math, form; `img` only
 * with a ticket (`ATTACHMENT_TAGS`), for that ticket's attachments (ADR 0023 A8).
 */
export const ALLOWED_TAGS = [
  "a",
  "blockquote",
  "br",
  "code",
  "del",
  "em",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hr",
  "input",
  "li",
  "ol",
  "p",
  "pre",
  "s",
  "strong",
  "table",
  "tbody",
  "td",
  "th",
  "thead",
  "tr",
  "ul",
] as const;

/**
 * Attributes per tag. Narrower than nh3: no `style` at all, because the CSP forbids
 * inline styles (`text-align` in table cells is the only one the server keeps).
 */
const ATTRIBUTES_BY_TAG: Readonly<Record<string, readonly string[]>> = {
  a: ["href", "class"],
  code: ["class"],
  input: ["type", "checked", "disabled", "class"],
  li: ["class"],
  ol: ["start"],
  ul: ["class"],
  img: ["src", "alt"],
};

/** Added to `ALLOWED_TAGS` when the HTML belongs to a ticket (`SanitizeOptions.ticketId`). */
export const ATTACHMENT_TAGS = ["img"] as const;

const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * The one image source the server's sanitizer keeps (ADR 0023 A8): a file of this very
 * ticket, `/api/v1/tickets/<ticketId>/attachments/<uuid>`, exact match. Another ticket's
 * file, a protocol-relative or absolute URL, `data:` or `blob:` never match.
 */
export function attachmentSrcPattern(ticketId: string): RegExp {
  return new RegExp(`^/api/v1/tickets/${escapeRegExp(ticketId)}/attachments/(?<id>${UUID})$`);
}

const ALLOWED_CLASSES = new Set([
  "ref",
  "ref-ticket",
  "ref-rule",
  "ref-mention",
  "contains-task-list",
  "task-list-item",
  "task-list-item-checkbox",
]);
const LANGUAGE_CLASS_RE = /^language-[a-z0-9+#-]{1,32}$/;

/** Mirrors vibesoar_markdown.references (ticket ids, rule numbers, logins). */
const TICKET = "(?:SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}";
const RULE = "[0-9]{1,9}";
const LOGIN = "[a-z][a-z0-9_.-]{0,61}[a-z0-9_]";

/** The only relative links the server emits (`INTERNAL_HREF_RE`); exact match. */
const SERVER_HREF_RE = new RegExp(
  `^/(?:tickets/(?<ticket>${TICKET})|rules/(?<rule>${RULE})|users/(?<login>${LOGIN}))$`,
);

/** In-app paths a sanitized link may carry; the feed routes them without a reload. */
export const APP_PATH_RE = new RegExp(
  `^/(?:tickets/${TICKET}|entities/user:${LOGIN}|rules/${RULE})$`,
);

/** External links: `https:` only, no whitespace or control characters, no credentials. */
function isSafeExternal(href: string): boolean {
  // eslint-disable-next-line no-control-regex -- the pattern refuses control characters in a link
  if (!/^https:\/\/[^\s\u0000-\u001f\u007f\\]+$/.test(href)) return false;
  try {
    const url = new URL(href);
    return url.protocol === "https:" && url.username === "" && url.password === "";
  } catch {
    return false;
  }
}

/**
 * The in-app path for a server reference link, or `undefined` if `href` is none.
 * Tickets keep their path, mentions open the user entity, rules keep `/rules/<n>`.
 */
export function appPathForServerHref(href: string): string | undefined {
  const groups = SERVER_HREF_RE.exec(href)?.groups;
  if (groups === undefined) return undefined;
  if (groups.ticket !== undefined) return `/tickets/${groups.ticket}`;
  if (groups.login !== undefined) return `/entities/user:${groups.login}`;
  if (groups.rule !== undefined) return `/rules/${groups.rule}`;
  return undefined;
}

const CONFIG = {
  ALLOWED_TAGS: [...ALLOWED_TAGS],
  ALLOWED_ATTR: ["href", "class", "type", "checked", "disabled", "start"],
  /**
   * DOMPurify checks the value of every attribute outside its URI-safe list against
   * ALLOWED_URI_REGEXP, which dropped `checked="checked"`, `type="checkbox"` and
   * `start="3"`. These four are validated by the attribute hook instead.
   */
  ADD_URI_SAFE_ATTR: ["type", "checked", "disabled", "start", "alt"],
  ALLOW_DATA_ATTR: false,
  ALLOW_ARIA_ATTR: false,
  ALLOW_UNKNOWN_PROTOCOLS: false,
  ALLOW_SELF_CLOSE_IN_ATTR: false,
  ALLOWED_URI_REGEXP: /^(?:https:\/\/|\/(?:tickets|rules|users|api\/v1\/tickets)\/)/,
  SAFE_FOR_XML: true,
  WHOLE_DOCUMENT: false,
  RETURN_DOM_FRAGMENT: true,
} satisfies Config;

/** With a ticket: `img` with `src` and `alt`, checked by the hook against the ticket. */
const CONFIG_WITH_IMAGES = {
  ...CONFIG,
  ALLOWED_TAGS: [...ALLOWED_TAGS, ...ATTACHMENT_TAGS],
  ALLOWED_ATTR: [...CONFIG.ALLOWED_ATTR, "src", "alt"],
} satisfies Config;

/** The ticket of the HTML being sanitized; read by the attribute hook. */
let currentImageSrc: RegExp | undefined;

let instance: ReturnType<typeof createDOMPurify> | undefined;

/**
 * A private DOMPurify instance, so these hooks never affect other callers. Only inputs
 * that arrived as checkboxes keep `checked` and `disabled`; those boolean attributes mean
 * "on" with any value and are normalised to the empty string.
 */
function purifier(): ReturnType<typeof createDOMPurify> {
  if (instance !== undefined) return instance;
  const purify = createDOMPurify(window);
  const inputsThatArrivedAsCheckboxes = new WeakSet<Node>();
  purify.addHook("uponSanitizeElement", (node, event) => {
    if (
      event.tagName === "input" &&
      node instanceof Element &&
      node.getAttribute("type")?.toLowerCase() === "checkbox"
    ) {
      inputsThatArrivedAsCheckboxes.add(node);
    }
  });
  purify.addHook("uponSanitizeAttribute", (node, event) => {
    const tag = node.nodeName.toLowerCase();
    const name = event.attrName;
    if (!(ATTRIBUTES_BY_TAG[tag] ?? []).includes(name)) {
      event.keepAttr = false;
      return;
    }
    const value = event.attrValue;
    if (name === "src") {
      event.keepAttr = tag === "img" && currentImageSrc?.test(value) === true;
    } else if (name === "alt") {
      event.keepAttr = tag === "img";
    } else if (name === "href") {
      event.keepAttr = SERVER_HREF_RE.test(value) || isSafeExternal(value);
    } else if (name === "class") {
      const kept = value
        .split(/\s+/)
        .filter((c) => ALLOWED_CLASSES.has(c) || (tag === "code" && LANGUAGE_CLASS_RE.test(c)));
      event.attrValue = kept.join(" ");
      event.keepAttr = kept.length > 0;
    } else if (name === "start") {
      event.keepAttr = /^[0-9]{1,9}$/.test(value);
    } else if (name === "type") {
      event.keepAttr = value.toLowerCase() === "checkbox";
      event.attrValue = "checkbox";
    } else if (name === "checked" || name === "disabled") {
      event.keepAttr = inputsThatArrivedAsCheckboxes.has(node);
      event.attrValue = "";
    }
  });
  instance = purify;
  return purify;
}

export interface SanitizeOptions {
  /** Accessible names for task list checkboxes, from the i18n catalog. */
  taskDone: string;
  taskOpen: string;
  /**
   * The ticket the HTML belongs to. Only then are images kept, and only this ticket's
   * attachments (ADR 0023 A8); without it every `img` is dropped, as before.
   */
  ticketId?: string | undefined;
  /** File names by attachment id: the alt text of an image that has none. */
  attachmentNames?: ReadonlyMap<string, string> | undefined;
  /** Alt text of an image whose file is not in `attachmentNames`. */
  imageFallbackAlt?: string | undefined;
}

/** Opens the full size in a new tab; the server serves it with a sandbox CSP (A7). */
function openFullSizeInNewTab(image: HTMLImageElement, src: string): void {
  const link = document.createElement("a");
  link.setAttribute("href", src);
  link.setAttribute("target", "_blank");
  link.setAttribute("rel", "noopener noreferrer nofollow");
  image.replaceWith(link);
  link.append(image);
}

/** Fixes up what DOMPurify left: link targets and rel, read-only checkboxes. */
function finish(root: DocumentFragment, options: SanitizeOptions): void {
  for (const link of root.querySelectorAll("a")) {
    const href = link.getAttribute("href");
    const appPath = href === null ? undefined : appPathForServerHref(href);
    if (appPath !== undefined) {
      link.setAttribute("href", appPath);
    } else if (href !== null && !isSafeExternal(href)) {
      link.removeAttribute("href");
    }
    link.setAttribute("rel", "noopener noreferrer nofollow");
  }
  const images =
    options.ticketId === undefined ? undefined : attachmentSrcPattern(options.ticketId);
  for (const image of root.querySelectorAll("img")) {
    const src = image.getAttribute("src");
    const id = src === null ? undefined : images?.exec(src)?.groups?.id;
    if (src === null || id === undefined) {
      image.remove();
      continue;
    }
    if ((image.getAttribute("alt") ?? "").trim() === "") {
      image.setAttribute("alt", options.attachmentNames?.get(id) ?? options.imageFallbackAlt ?? "");
    }
    if (image.closest("a") === null) openFullSizeInNewTab(image, src);
  }
  for (const input of root.querySelectorAll("input")) {
    input.setAttribute("type", "checkbox");
    input.setAttribute("disabled", "");
    input.setAttribute(
      "aria-label",
      input.hasAttribute("checked") ? options.taskDone : options.taskOpen,
    );
  }
}

/**
 * Sanitizes server HTML (an `ActivityEntry.html` or a `previewMarkdown` result) and
 * returns HTML that is safe to assign to `innerHTML`.
 *
 * The client-side second sanitizer for server-rendered markdown HTML (NFR-11). The API
 * renders markdown with markdown-it-py and cleans it with nh3 (packages/markdown). This
 * module repeats that allowlist with DOMPurify, so even a compromised or buggy server
 * response renders inert. It also turns the server's reference links into in-app paths
 * the router understands.
 */
export function sanitizeHtml(html: string, options: SanitizeOptions): string {
  const withImages = options.ticketId !== undefined;
  currentImageSrc = withImages ? attachmentSrcPattern(options.ticketId ?? "") : undefined;
  let fragment: DocumentFragment;
  try {
    fragment = purifier().sanitize(html, withImages ? CONFIG_WITH_IMAGES : CONFIG);
  } finally {
    currentImageSrc = undefined;
  }
  finish(fragment, options);
  const container = document.createElement("div");
  container.append(fragment);
  return container.innerHTML;
}
