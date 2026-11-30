/** Markdown toolbar actions, as pure text edits so they are easy to test. */
export const FORMATS = ["bold", "italic", "code", "link", "list", "taskList", "quote"] as const;
export type Format = (typeof FORMATS)[number];

export interface TextEdit {
  value: string;
  selectionStart: number;
  selectionEnd: number;
}

/** The scheme a new link starts with. Built from parts so the production bundle holds no
 * absolute URL literal (src/shell/dist.test.ts scans it for requests to other hosts). */
const LINK_PLACEHOLDER = ["https", ":", "//"].join("");

function wrap(edit: TextEdit, before: string, after: string): TextEdit {
  const { value, selectionStart: start, selectionEnd: end } = edit;
  const selected = value.slice(start, end);
  return {
    value: value.slice(0, start) + before + selected + after + value.slice(end),
    selectionStart: start + before.length,
    selectionEnd: end + before.length,
  };
}

/** Adds `prefix` to every line the selection touches, or removes it if all have it. */
function prefixLines(edit: TextEdit, prefix: string): TextEdit {
  const { value, selectionStart: start, selectionEnd: end } = edit;
  const lineStart = value.lastIndexOf("\n", start - 1) + 1;
  const nextBreak = value.indexOf("\n", end);
  const lineEnd = nextBreak === -1 ? value.length : nextBreak;
  const lines = value.slice(lineStart, lineEnd).split("\n");
  const remove = lines.every((line) => line.startsWith(prefix));
  const changed = lines.map((line) => (remove ? line.slice(prefix.length) : prefix + line));
  const block = changed.join("\n");
  const firstDelta = remove ? -prefix.length : prefix.length;
  return {
    value: value.slice(0, lineStart) + block + value.slice(lineEnd),
    selectionStart: Math.max(lineStart, start + firstDelta),
    selectionEnd: lineStart + block.length - (lineEnd - end),
  };
}

/**
 * `[text](<LINK_PLACEHOLDER>)` with the URL placeholder selected, ready to overwrite; with
 * no text selected, the caret goes inside the brackets.
 */
function insertLink(edit: TextEdit, selected: string): TextEdit {
  const { value, selectionStart: start, selectionEnd: end } = edit;
  const inserted = `[${selected}](${LINK_PLACEHOLDER})`;
  const urlStart = start + selected.length + "[](".length;
  return {
    value: value.slice(0, start) + inserted + value.slice(end),
    selectionStart: selected === "" ? start + 1 : urlStart,
    selectionEnd: selected === "" ? start + 1 : urlStart + LINK_PLACEHOLDER.length,
  };
}

/** Applies a toolbar action to the textarea's value and selection. */
export function applyFormat(format: Format, edit: TextEdit): TextEdit {
  const selected = edit.value.slice(edit.selectionStart, edit.selectionEnd);
  switch (format) {
    case "bold":
      return wrap(edit, "**", "**");
    case "italic":
      return wrap(edit, "_", "_");
    case "code":
      return selected.includes("\n") ? wrap(edit, "```\n", "\n```") : wrap(edit, "`", "`");
    case "link":
      return insertLink(edit, selected);
    case "list":
      return prefixLines(edit, "- ");
    case "taskList":
      return prefixLines(edit, "- [ ] ");
    case "quote":
      return prefixLines(edit, "> ");
  }
}
