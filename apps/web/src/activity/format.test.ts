import { describe, expect, it } from "vitest";

import { applyFormat, type Format, type TextEdit } from "./format";

/** `|` marks the selection: `a|b|c` selects "b". */
function parse(marked: string): TextEdit {
  const start = marked.indexOf("|");
  const end = marked.indexOf("|", start + 1);
  return {
    value: marked.replace(/\|/g, ""),
    selectionStart: start,
    selectionEnd: end === -1 ? start : end - 1,
  };
}

function show(edit: TextEdit): string {
  const { value, selectionStart: s, selectionEnd: e } = edit;
  return s === e
    ? `${value.slice(0, s)}|${value.slice(s)}`
    : `${value.slice(0, s)}|${value.slice(s, e)}|${value.slice(e)}`;
}

function run(format: Format, marked: string): string {
  return show(applyFormat(format, parse(marked)));
}

describe("applyFormat", () => {
  it.each([
    ["bold", "a |word| b", "a **|word|** b"],
    ["bold", "a | b", "a **|** b"],
    ["italic", "|word|", "_|word|_"],
    ["code", "run |ls|", "run `|ls|`"],
    ["code", "|a\nb|", "```\n|a\nb|\n```"],
  ] as const)("%s wraps the selection: %j", (format, input, expected) => {
    expect(run(format, input)).toBe(expected);
  });

  it("link keeps the text and selects the URL placeholder", () => {
    expect(run("link", "see |docs|")).toBe("see [docs](|https://|)");
  });

  it("link without a selection puts the cursor into the text", () => {
    expect(run("link", "see |")).toBe("see [|](https://)");
  });

  it.each([
    ["list", "- "],
    ["taskList", "- [ ] "],
    ["quote", "> "],
  ] as const)("%s prefixes every selected line and toggles back", (format, prefix) => {
    const once = applyFormat(format, parse("intro\nfi|rst\nsec|ond"));
    expect(once.value).toBe(`intro\n${prefix}first\n${prefix}second`);
    const twice = applyFormat(format, once);
    expect(twice.value).toBe("intro\nfirst\nsecond");
  });

  it("prefixes the current line when nothing is selected", () => {
    expect(run("quote", "one\ntw|o")).toBe("one\n> tw|o");
  });
});
