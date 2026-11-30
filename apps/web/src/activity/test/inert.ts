import { ALLOWED_TAGS, APP_PATH_RE, attachmentSrcPattern } from "../sanitize";

const ALLOWED = new Set<string>(ALLOWED_TAGS);
const URL_ATTRIBUTES = ["src", "srcset", "action", "formaction", "xlink:href", "data", "srcdoc"];

export interface InertOptions {
  /**
   * The ticket the HTML belongs to (ADR 0023 A8). Only then may an `<img>` load, and only
   * from `/api/v1/tickets/<ticketId>/attachments/<uuid>`, with `alt` and nothing else; its
   * wrapping link may point to the same URL and open it in a new tab (with `rel`).
   */
  ticketId?: string;
}

/** An attachment image of the ticket: exactly `src` (this ticket's file) and `alt`. */
function allowedImage(element: Element, pattern: RegExp | undefined): boolean {
  if (pattern === undefined || element.tagName.toLowerCase() !== "img") return false;
  const names = [...element.attributes].map((attribute) => attribute.name.toLowerCase());
  return (
    names.every((name) => name === "src" || name === "alt") &&
    pattern.test(element.getAttribute("src") ?? "")
  );
}

/** The link around an attachment image: same URL, new tab, `rel`, one image inside. */
function allowedImageLink(element: Element, pattern: RegExp | undefined): boolean {
  if (pattern === undefined || element.tagName.toLowerCase() !== "a") return false;
  const href = element.getAttribute("href") ?? "";
  const image = element.querySelector("img");
  return (
    pattern.test(href) &&
    element.getAttribute("target") === "_blank" &&
    image !== null &&
    image.getAttribute("src") === href &&
    element.children.length === 1
  );
}

/** Everything inside `root` that could execute script, load a resource or escape. */
export function inertProblems(root: Element, options: InertOptions = {}): string[] {
  const problems: string[] = [];
  const images =
    options.ticketId === undefined ? undefined : attachmentSrcPattern(options.ticketId);
  for (const element of root.querySelectorAll("*")) {
    const tag = element.tagName.toLowerCase();
    if (allowedImage(element, images)) continue;
    const imageLink = allowedImageLink(element, images);
    if (!ALLOWED.has(tag)) problems.push(`tag <${tag}>`);
    if (element.namespaceURI !== "http://www.w3.org/1999/xhtml") {
      problems.push(`namespace ${String(element.namespaceURI)}`);
    }
    for (const attribute of element.attributes) {
      const name = attribute.name.toLowerCase();
      if (name.startsWith("on")) problems.push(`handler ${name} on <${tag}>`);
      if (name === "style") problems.push(`style on <${tag}>`);
      if (name === "id" || name === "name") problems.push(`${name} on <${tag}> (DOM clobbering)`);
      if (URL_ATTRIBUTES.includes(name)) problems.push(`${name} on <${tag}>`);
    }
    if (tag === "a") {
      const href = element.getAttribute("href");
      if (
        href !== null &&
        !imageLink &&
        !APP_PATH_RE.test(href) &&
        !/^https:\/\/[^\s@\\]+$/.test(href)
      ) {
        problems.push(`href ${href}`);
      }
      if (element.getAttribute("rel") !== "noopener noreferrer nofollow") {
        problems.push("link without rel");
      }
      if (element.hasAttribute("target") && !imageLink) problems.push("link with target");
    }
    if (tag === "input") {
      if (element.getAttribute("type") !== "checkbox") problems.push("non-checkbox input");
      if (!element.hasAttribute("disabled")) problems.push("enabled input");
    }
  }
  return problems;
}

/** `inertProblems` for every rendered markdown block (MarkdownHtml) under `root`. */
export function markdownProblems(root: Element, options: InertOptions = {}): string[] {
  const blocks = [...root.querySelectorAll('[class~="markdown"]')];
  if (blocks.length === 0) return ["no markdown block rendered"];
  return blocks.flatMap((block) => inertProblems(block, options));
}

const EVENTS = [
  "click",
  "mouseover",
  "focus",
  "error",
  "load",
  "toggle",
  "animationstart",
  "transitionend",
];

/**
 * Fires every event a payload could hook on every element under `root`. Links would
 * navigate jsdom, and the default action is not part of the check, so it is prevented.
 */
export function fireEverything(root: Element): void {
  for (const element of [root, ...root.querySelectorAll("*")]) {
    for (const type of EVENTS) {
      const event = new Event(type, { bubbles: false, cancelable: true });
      element.addEventListener(type, (e) => e.preventDefault(), { once: true });
      element.dispatchEvent(event);
    }
  }
}
