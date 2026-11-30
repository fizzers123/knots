/** A small DOM helper in place of jest-dom, which the web app does not depend on. */
export function description(element: Element): string {
  const ids = element.getAttribute("aria-describedby");
  if (ids === null) return "";
  return ids
    .split(/\s+/)
    .map((id) => document.getElementById(id)?.textContent?.trim() ?? "")
    .filter((text) => text !== "")
    .join(" ");
}

export function isDisabled(element: Element): boolean {
  return element instanceof HTMLButtonElement && element.disabled;
}
