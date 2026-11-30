import type { FeatureMessages } from "../i18n";

/**
 * Strings of the command palette (RD-010). Terms follow docs/glossary.md: work item, team,
 * queue, firewall rule, side peek.
 */
export const messages = {
  en: {
    "palette.title": "Search or jump to",
    "palette.close": "Close (Esc)",
    "palette.scope.rules": "rules",
    "palette.scope.people": "people",
    "palette.scope.pages": "pages and forms",
    "palette.scope.hint":
      "Start with # for firewall rules, @ for people or > for pages and forms. Type at least {min} characters to search. Arrow keys move, Enter opens, Shift+Enter opens a work item in the side peek, Escape closes.",
    "palette.scope.current.all": "Scope: everything you may open",
    "palette.scope.current.rules": "Scope: firewall rules",
    "palette.scope.current.people": "Scope: people",
    "palette.scope.current.pages": "Scope: pages and forms in your sidebar",
    "palette.group.recent": "Recently opened",
    "palette.group.rules": "Firewall rules",
    "palette.group.workItems": "Work items",
    "palette.group.people": "People",
    "palette.group.entities": "Entities",
    "palette.group.pages": "Pages and forms in your sidebar",
    "palette.page.new": "New",
    "palette.kind.workItem": "Work item",
    "palette.kind.rule": "Firewall rule",
    "palette.rule": "Rule #{number}",
    "palette.status.type": "Type at least {min} characters to search.",
    "palette.status.searching": "Searching…",
    "palette.status.error": "Search is unavailable. Pages still work.",
    "palette.status.empty": "Nothing found for “{query}”.",
    "palette.status.count.one": "{count} result",
    "palette.status.count.other": "{count} results",
    "palette.keys.label": "Keys",
    "palette.keys.up": "↑",
    "palette.keys.down": "↓",
    "palette.keys.move": "move",
    "palette.keys.enter": "Enter",
    "palette.keys.open": "open",
    "palette.keys.shiftEnter": "Shift Enter",
    "palette.keys.peek": "open in side peek",
    "palette.keys.esc": "Esc",
    "palette.safe": "Nothing here approves, runs or changes a state.",
  },
} satisfies FeatureMessages;
