import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * The demo video of the README (OS-013, OS-015): the scenes in order, each with the caption
 * shown in the lower bar and the line the narrator speaks. The data lives in
 * `storyboard.json` beside this file, so the narration step (`scripts/demo_video/narrate.py`)
 * reads the same lines; its `lexicon` spells, in CMUdict's ARPAbet, the words the
 * pronouncing dictionary does not know. The operator (`demo-video.op.ts`) plays the scenes;
 * the unit test checks the plan against the issues' limits (60 to 120 seconds, English
 * captions and lines, no address or host in either).
 */
export const SCENE_IDS = [
  "queue",
  "alert",
  "activity",
  "action",
  "approval",
  "provenance",
  "reporting",
  "end",
] as const;

export type SceneId = (typeof SCENE_IDS)[number];

export interface Scene {
  id: SceneId;
  caption: string;
  narration: string;
}

export interface Storyboard {
  scenes: Scene[];
  lexicon: Record<string, string>;
}

export const STORYBOARD_FILE = resolve(import.meta.dirname, "storyboard.json");

export const VIDEO_SIZE = { width: 1280, height: 720 } as const;

export const MIN_TAKE_SECONDS = 60;
export const MAX_TAKE_SECONDS = 120;

/**
 * A narrator's pace for the plan, before the voice has spoken: the voice of
 * `scripts/demo_video/voice.py` speaks about 2.6 words a second. The take uses the real
 * length of each line (`narration.json`).
 */
export const PLANNED_WORDS_PER_SECOND = 2.5;

/** The pause after a line before the next scene's caption, in the plan and the take. */
export const LINE_GAP_MS = 600;

/**
 * The time the stack and the cursor take in a take beyond the lines (page loads, the dry run
 * at the connector, the approved run in the worker): the first take on an isolated stack
 * took 106.8 s for 71 s of holds, and the narrated scenes overlap most of it.
 */
export const STACK_ALLOWANCE_SECONDS = 30;

const ARPABET_ENTRY = /^(?:[A-Z]{1,2}[012]? )*[A-Z]{1,2}[012]?$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSceneId(value: unknown): value is SceneId {
  return SCENE_IDS.some((id) => id === value);
}

function parseScene(value: unknown, index: number): Scene {
  if (!isRecord(value)) throw new Error(`storyboard: scene ${index} is not an object`);
  const { id, caption, narration } = value;
  const keys = Object.keys(value).sort().join(",");
  if (keys !== "caption,id,narration") {
    throw new Error(`storyboard: scene ${index} has the fields ${keys}`);
  }
  if (!isSceneId(id)) throw new Error(`storyboard: scene ${index} has an unknown id`);
  if (typeof caption !== "string" || typeof narration !== "string") {
    throw new Error(`storyboard: scene ${id} needs a caption and a narration`);
  }
  return { id, caption, narration };
}

/** The storyboard file, checked field by field: nothing else is read from it. */
export function parseStoryboard(value: unknown): Storyboard {
  if (!isRecord(value) || !Array.isArray(value["scenes"]) || !isRecord(value["lexicon"])) {
    throw new Error("storyboard: needs scenes and a lexicon");
  }
  const lexicon: Record<string, string> = {};
  for (const [word, entry] of Object.entries(value["lexicon"])) {
    if (!/^[a-z]+$/.test(word) || typeof entry !== "string" || !ARPABET_ENTRY.test(entry)) {
      throw new Error(`storyboard: the lexicon entry ${word} is not lower-case ARPAbet`);
    }
    lexicon[word] = entry;
  }
  const scenes = value["scenes"].map((scene, index) => parseScene(scene, index));
  return { scenes, lexicon };
}

export const STORYBOARD = parseStoryboard(JSON.parse(readFileSync(STORYBOARD_FILE, "utf8")));
export const SCENES: readonly Scene[] = STORYBOARD.scenes;

export function wordCount(line: string): number {
  return line.split(/\s+/).filter((word) => /[A-Za-z]/.test(word)).length;
}

/** The plan's length of a scene: its line at the planned pace, then the gap. */
export function plannedSceneMs(s: Scene): number {
  return Math.round((wordCount(s.narration) / PLANNED_WORDS_PER_SECOND) * 1000) + LINE_GAP_MS;
}

export function plannedSeconds(scenes: readonly Scene[]): number {
  return scenes.reduce((sum, s) => sum + plannedSceneMs(s), 0) / 1000;
}

export function scene(id: SceneId): Scene {
  const found = SCENES.find((candidate) => candidate.id === id);
  if (found === undefined) throw new Error(`no scene ${id}`);
  return found;
}

const DOCUMENTATION_RANGES = ["192.0.2.", "198.51.100.", "203.0.113."] as const;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const URL_OR_HOST = /\b(?:https?:\/\/|www\.)|\b[a-z0-9-]+\.(?:com|net|org|ch|io|local|lan|de)\b/i;
const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
const SPEAKABLE = /^[A-Za-z ,.:?!']+$/;

/**
 * Why a caption may not go into the video: a URL or host name, an address outside the
 * documentation ranges, or text that is not plain English ASCII. Empty when it may.
 */
export function captionProblems(caption: string): string[] {
  const problems: string[] = [];
  if (!PRINTABLE_ASCII.test(caption)) problems.push("not plain ASCII");
  if (URL_OR_HOST.test(caption)) problems.push("names a URL or host");
  for (const address of caption.match(IPV4) ?? []) {
    if (!DOCUMENTATION_RANGES.some((range) => address.startsWith(range))) {
      problems.push(`address outside the documentation ranges: ${address}`);
    }
  }
  return problems;
}

/**
 * Why a line may not be spoken: the caption's problems, or anything but words and
 * punctuation (a digit, an id, a symbol), which the voice would have to guess. Numbers are
 * spelled out in words.
 */
export function narrationProblems(line: string): string[] {
  const problems = captionProblems(line);
  if (!SPEAKABLE.test(line)) problems.push("not only words and punctuation");
  return problems;
}

export interface PointerMark {
  scene: SceneId;
  label: string;
  seconds: number;
}

export interface SceneMark {
  id: SceneId;
  startSeconds: number;
  captionSeconds: number;
  endSeconds: number;
}

/** The moment of a scene the reviewer's still frame shows: two thirds into it. */
export function stillSeconds(mark: { startSeconds: number; endSeconds: number }): number {
  return mark.startSeconds + ((mark.endSeconds - mark.startSeconds) * 2) / 3;
}
