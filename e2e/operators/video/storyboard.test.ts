import { describe, expect, it } from "vitest";

import {
  MAX_TAKE_SECONDS,
  MIN_TAKE_SECONDS,
  PLANNED_WORDS_PER_SECOND,
  SCENES,
  STACK_ALLOWANCE_SECONDS,
  STORYBOARD,
  VIDEO_SIZE,
  captionProblems,
  narrationProblems,
  parseStoryboard,
  plannedSceneMs,
  plannedSeconds,
  scene,
  stillSeconds,
  wordCount,
} from "./storyboard";

describe("the demo video's storyboard (OS-013, OS-015)", () => {
  it("tells the issue's story in its order", () => {
    expect(SCENES.map((s) => s.id)).toEqual([
      "queue",
      "alert",
      "activity",
      "action",
      "approval",
      "provenance",
      "reporting",
      "end",
    ]);
  });

  it("plans a take of 60 to 120 seconds, with the stack's own time on top", () => {
    const planned = plannedSeconds(SCENES);
    expect(planned).toBeGreaterThanOrEqual(MIN_TAKE_SECONDS);
    expect(planned + STACK_ALLOWANCE_SECONDS).toBeLessThanOrEqual(MAX_TAKE_SECONDS);
  });

  it("plans every scene at least as long as its spoken line", () => {
    for (const s of SCENES) {
      expect(plannedSceneMs(s)).toBeGreaterThan(
        (wordCount(s.narration) / PLANNED_WORDS_PER_SECOND) * 1000,
      );
    }
  });

  it("records at 1280 x 720", () => {
    expect(VIDEO_SIZE).toEqual({ width: 1280, height: 720 });
  });

  it.each(SCENES.map((s) => [s.id, s.caption]))("captions %s in plain English", (_id, text) => {
    expect(captionProblems(text)).toEqual([]);
  });

  it.each(SCENES.map((s) => [s.id, s.narration]))("narrates %s in plain words", (_id, line) => {
    expect(narrationProblems(line)).toEqual([]);
  });

  it("names the demo's own facts in its captions", () => {
    expect(scene("alert").caption).toContain("SEC-INC-48213");
    expect(scene("provenance").caption).toContain("FW-REQ-31402");
    expect(scene("reporting").caption).toContain("FINMA");
    expect(scene("end").caption).toContain("fictional");
    expect(scene("end").narration).toContain("fictional");
  });

  it("speaks of the fictional people by name only, with no pronoun", () => {
    for (const s of SCENES) {
      expect(s.narration).not.toMatch(/\b(?:he|his|him|she|her|hers)\b/i);
    }
  });

  it("refuses a caption with a host, a URL or a private address", () => {
    expect(captionProblems("Open https://knots.example/queues")).toContain("names a URL or host");
    expect(captionProblems("Served from ops-box.lan")).toContain("names a URL or host");
    expect(captionProblems("C2 at 10.0.0.10")).toEqual([
      "address outside the documentation ranges: 10.0.0.10",
    ]);
    expect(captionProblems("C2 at 203.0.113.47")).toEqual([]);
    expect(captionProblems("Grüezi")).toEqual(["not plain ASCII"]);
  });

  it("refuses a line with digits or symbols, which the voice would guess", () => {
    expect(narrationProblems("Rule 88 knows why.")).toEqual(["not only words and punctuation"]);
    expect(narrationProblems("Rule #eighty")).toEqual(["not only words and punctuation"]);
    expect(narrationProblems("Rule eighty eight knows why.")).toEqual([]);
  });

  it("spells every lexicon word in ARPAbet", () => {
    expect(STORYBOARD.lexicon["finma"]).toBe("F IH1 N M AH0");
    expect(() => parseStoryboard({ scenes: [], lexicon: { finma: "fɪnma" } })).toThrow(
      /not lower-case ARPAbet/,
    );
  });

  it("refuses a scene with a field it does not know", () => {
    const extra = { id: "queue", caption: "c", narration: "n", host: "x" };
    expect(() => parseStoryboard({ scenes: [extra], lexicon: {} })).toThrow(/fields/);
    const unknown = { id: "intro", caption: "c", narration: "n" };
    expect(() => parseStoryboard({ scenes: [unknown], lexicon: {} })).toThrow(/unknown id/);
  });

  it("takes each scene's still two thirds into it", () => {
    expect(stillSeconds({ startSeconds: 3, endSeconds: 9 })).toBe(7);
  });
});
