import { describe, expect, it } from "vitest";

import { ID, opusWebm, preSkip, sizeBytes, type OpusPacket } from "./webm";

interface Node {
  id: number;
  data: Uint8Array;
}

function readVint(bytes: Uint8Array, at: number, keepMarker: boolean): [number, number] {
  const first = bytes[at] ?? 0;
  let length = 1;
  while (length <= 8 && (first & (0x80 >> (length - 1))) === 0) length += 1;
  let value = keepMarker ? first : first & (0xff >> length);
  for (let index = 1; index < length; index += 1) value = value * 256 + (bytes[at + index] ?? 0);
  return [value, length];
}

function children(bytes: Uint8Array): Node[] {
  const nodes: Node[] = [];
  let at = 0;
  while (at < bytes.length) {
    const [id, idLength] = readVint(bytes, at, true);
    const [size, sizeLength] = readVint(bytes, at + idLength, false);
    const start = at + idLength + sizeLength;
    nodes.push({ id, data: bytes.subarray(start, start + size) });
    at = start + size;
  }
  return nodes;
}

function only(nodes: Node[], id: number): Node {
  const found = nodes.filter((node) => node.id === id);
  expect(found).toHaveLength(1);
  const [node] = found;
  if (node === undefined) throw new Error("missing");
  return node;
}

function uintOf(node: Node): number {
  return node.data.reduce((value, byte) => value * 256 + byte, 0);
}

function textOf(node: Node): string {
  return new TextDecoder().decode(node.data);
}

function opusHead(skip: number): Uint8Array {
  const head = new Uint8Array(19);
  head.set(new TextEncoder().encode("OpusHead"));
  const view = new DataView(head.buffer);
  view.setUint8(8, 1);
  view.setUint8(9, 1);
  view.setUint16(10, skip, true);
  view.setUint32(12, 48_000, true);
  return head;
}

function packets(count: number): OpusPacket[] {
  return Array.from({ length: count }, (_, index) => ({
    timestampUs: index * 20_000,
    data: Uint8Array.from([0xfc, index % 256, 7]),
  }));
}

describe("the narration's WebM (OS-015)", () => {
  const file = opusWebm({
    opusHead: opusHead(312),
    sampleRate: 48_000,
    channels: 1,
    packets: packets(600),
    durationSeconds: 12,
  });
  const top = children(file);

  it("declares a WebM document", () => {
    expect(top.map((node) => node.id)).toEqual([ID.ebml, ID.segment]);
    expect(textOf(only(children(only(top, ID.ebml).data), ID.docType))).toBe("webm");
  });

  it("holds one Opus audio track with its header and pre-skip", () => {
    const segment = children(only(top, ID.segment).data);
    const entry = children(only(children(only(segment, ID.tracks).data), ID.trackEntry).data);
    expect(textOf(only(entry, ID.codecId))).toBe("A_OPUS");
    expect(uintOf(only(entry, ID.trackType))).toBe(2);
    expect(only(entry, ID.codecPrivate).data).toEqual(opusHead(312));
    expect(uintOf(only(entry, ID.codecDelay))).toBe(6_500_000);
    const audio = children(only(entry, ID.audio).data);
    expect(uintOf(only(audio, ID.channels))).toBe(1);
  });

  it("keeps every packet, in order, at its own time", () => {
    const segment = children(only(top, ID.segment).data);
    const times: number[] = [];
    for (const cluster of segment.filter((node) => node.id === ID.cluster)) {
      const parts = children(cluster.data);
      const start = uintOf(only(parts, ID.timestamp));
      for (const block of parts.filter((node) => node.id === ID.simpleBlock)) {
        expect(block.data[0]).toBe(0x81);
        expect(block.data[3]).toBe(0x80);
        const relative = new DataView(block.data.buffer, block.data.byteOffset).getInt16(1);
        expect(relative).toBeLessThan(5_000);
        times.push(start + relative);
      }
    }
    expect(times).toEqual(Array.from({ length: 600 }, (_, index) => index * 20));
  });

  it("writes sizes in their shortest form and never the reserved all-ones value", () => {
    expect(sizeBytes(0)).toEqual(Uint8Array.from([0x80]));
    expect(sizeBytes(126)).toEqual(Uint8Array.from([0xfe]));
    expect(sizeBytes(127)).toEqual(Uint8Array.from([0x40, 0x7f]));
    expect(sizeBytes(300)).toEqual(Uint8Array.from([0x41, 0x2c]));
  });

  it("refuses a description that is not an OpusHead, and a rate Opus in WebM does not use", () => {
    expect(preSkip(opusHead(312))).toBe(312);
    expect(() => preSkip(new Uint8Array(19))).toThrow(/OpusHead/);
    expect(() =>
      opusWebm({
        opusHead: opusHead(0),
        sampleRate: 24_000,
        channels: 1,
        packets: [],
        durationSeconds: 1,
      }),
    ).toThrow(/48000 Hz/);
  });
});
