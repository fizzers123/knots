import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import type { Browser } from "@playwright/test";

import { SCENE_IDS, type SceneId } from "./storyboard";
import type { OpusPacket, OpusTrack } from "./webm";

/**
 * The spoken lines (OS-015): `scripts/demo_video/narrate.py` writes one WAV per scene and
 * `narration.json` with each line's length before the take, so every scene lasts as long
 * as its line. After the take, `encodeNarration` lays each line at the moment its caption
 * appeared and encodes the track as Opus with Chromium's own WebCodecs encoder (libopus,
 * BSD-3-Clause): no GPL tool, nothing new to install.
 */
export interface NarrationLine {
  id: SceneId;
  file: string;
  seconds: number;
}

export interface Narration {
  sampleRate: number;
  lines: NarrationLine[];
}

export const OPUS_SAMPLE_RATE = 48_000;
export const OPUS_BITRATE = 32_000;
const ENCODE_CHUNK_SECONDS = 1;

/** A page of its own origin, so WebCodecs (secure contexts only) is available. */
const NARRATION_ORIGIN = "https://narration.invalid/";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseLine(value: unknown): NarrationLine {
  if (!isRecord(value)) throw new Error("narration: a line is not an object");
  const { id, file, seconds } = value;
  const known = SCENE_IDS.find((candidate) => candidate === id);
  if (known === undefined) throw new Error("narration: unknown scene");
  if (typeof file !== "string" || !/^[a-z]+\.wav$/.test(file)) {
    throw new Error("narration: a line's file must be <scene>.wav in the narration folder");
  }
  if (typeof seconds !== "number" || !(seconds > 0)) {
    throw new Error("narration: a line needs a positive length");
  }
  return { id: known, file, seconds };
}

export function parseNarration(value: unknown): Narration {
  if (!isRecord(value) || typeof value["sampleRate"] !== "number") {
    throw new Error("narration: needs a sample rate and lines");
  }
  const lines = value["lines"];
  if (!Array.isArray(lines)) throw new Error("narration: needs a sample rate and lines");
  return { sampleRate: value["sampleRate"], lines: lines.map(parseLine) };
}

export function readNarration(folder: string): Narration {
  return parseNarration(JSON.parse(readFileSync(resolve(folder, "narration.json"), "utf8")));
}

export function lineOf(narration: Narration, id: SceneId): NarrationLine {
  const line = narration.lines.find((candidate) => candidate.id === id);
  if (line === undefined) throw new Error(`narration: no line for the scene ${id}`);
  return line;
}

export interface Placement {
  id: SceneId;
  atSeconds: number;
}

interface EncodedTrack {
  description: string;
  packets: { timestampUs: number; data: string }[];
}

/**
 * The narration track of the take: every line at its scene's caption moment, as Opus
 * packets at 48 kHz mono, in a browser context that is never recorded.
 */
export async function encodeNarration(
  browser: Browser,
  folder: string,
  narration: Narration,
  placements: readonly Placement[],
  durationSeconds: number,
): Promise<OpusTrack> {
  const clips = placements.map((placement) => ({
    atSeconds: placement.atSeconds,
    wav: readFileSync(resolve(folder, lineOf(narration, placement.id).file)).toString("base64"),
  }));
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.route(`${NARRATION_ORIGIN}**`, (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html",
        body: "<!doctype html><title>n</title>",
      }),
    );
    await page.goto(NARRATION_ORIGIN);
    const encoded: EncodedTrack = await page.evaluate(
      async ({ clips: parts, seconds, sampleRate, bitrate, chunkSeconds }) => {
        const decode = (base64: string): ArrayBuffer => {
          const raw = atob(base64);
          const bytes = new Uint8Array(raw.length);
          for (let index = 0; index < raw.length; index += 1) bytes[index] = raw.charCodeAt(index);
          return bytes.buffer;
        };
        const encode = (bytes: Uint8Array): string => {
          let raw = "";
          for (const byte of bytes) raw += String.fromCharCode(byte);
          return btoa(raw);
        };
        const frames = Math.ceil(seconds * sampleRate);
        const mix = new OfflineAudioContext(1, frames, sampleRate);
        for (const part of parts) {
          const source = mix.createBufferSource();
          source.buffer = await mix.decodeAudioData(decode(part.wav));
          source.connect(mix.destination);
          source.start(part.atSeconds);
        }
        const track = (await mix.startRendering()).getChannelData(0);
        const packets: { timestampUs: number; data: string }[] = [];
        let description = "";
        let failure = "";
        const encoder = new AudioEncoder({
          output: (chunk, metadata) => {
            const data = new Uint8Array(chunk.byteLength);
            chunk.copyTo(data);
            packets.push({ timestampUs: chunk.timestamp, data: encode(data) });
            const head = metadata?.decoderConfig?.description;
            if (head !== undefined && description === "") {
              description = encode(
                ArrayBuffer.isView(head)
                  ? new Uint8Array(head.buffer, head.byteOffset, head.byteLength)
                  : new Uint8Array(head),
              );
            }
          },
          error: (error) => {
            failure = String(error);
          },
        });
        encoder.configure({ codec: "opus", sampleRate, numberOfChannels: 1, bitrate });
        const step = chunkSeconds * sampleRate;
        for (let start = 0; start < track.length; start += step) {
          const piece = track.slice(start, Math.min(track.length, start + step));
          encoder.encode(
            new AudioData({
              format: "f32-planar",
              sampleRate,
              numberOfFrames: piece.length,
              numberOfChannels: 1,
              timestamp: Math.round((start / sampleRate) * 1_000_000),
              data: piece,
            }),
          );
        }
        await encoder.flush();
        encoder.close();
        if (failure !== "") throw new Error(failure);
        return { description, packets };
      },
      {
        clips,
        seconds: durationSeconds,
        sampleRate: OPUS_SAMPLE_RATE,
        bitrate: OPUS_BITRATE,
        chunkSeconds: ENCODE_CHUNK_SECONDS,
      },
    );
    if (encoded.description === "") throw new Error("narration: the encoder gave no OpusHead");
    const packets: OpusPacket[] = encoded.packets.map((packet) => ({
      timestampUs: packet.timestampUs,
      data: Uint8Array.from(Buffer.from(packet.data, "base64")),
    }));
    return {
      opusHead: Uint8Array.from(Buffer.from(encoded.description, "base64")),
      sampleRate: OPUS_SAMPLE_RATE,
      channels: 1,
      packets,
      durationSeconds,
    };
  } finally {
    await context.close();
  }
}
