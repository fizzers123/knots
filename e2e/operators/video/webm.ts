/**
 * A WebM file with one Opus audio track (OS-015): the narration, encoded by Chromium's
 * WebCodecs `AudioEncoder`, in the container that `scripts/demo_video/knots_video.py`
 * copies into the video with Playwright's ffmpeg. Only what such a file needs: the EBML
 * header, the segment's info, one track and clusters of simple blocks, with known sizes.
 */
export interface OpusPacket {
  timestampUs: number;
  data: Uint8Array;
}

export interface OpusTrack {
  /** The Opus identification header (`OpusHead`), the encoder's decoder description. */
  opusHead: Uint8Array;
  sampleRate: number;
  channels: number;
  packets: OpusPacket[];
  durationSeconds: number;
}

export const ID = {
  ebml: 0x1a45dfa3,
  ebmlVersion: 0x4286,
  ebmlReadVersion: 0x42f7,
  ebmlMaxIdLength: 0x42f2,
  ebmlMaxSizeLength: 0x42f3,
  docType: 0x4282,
  docTypeVersion: 0x4287,
  docTypeReadVersion: 0x4285,
  segment: 0x18538067,
  info: 0x1549a966,
  timestampScale: 0x2ad7b1,
  duration: 0x4489,
  muxingApp: 0x4d80,
  writingApp: 0x5741,
  tracks: 0x1654ae6b,
  trackEntry: 0xae,
  trackNumber: 0xd7,
  trackUid: 0x73c5,
  trackType: 0x83,
  flagLacing: 0x9c,
  codecId: 0x86,
  codecPrivate: 0x63a2,
  codecDelay: 0x56aa,
  seekPreRoll: 0x56bb,
  audio: 0xe1,
  samplingFrequency: 0xb5,
  channels: 0x9f,
  cluster: 0x1f43b675,
  timestamp: 0xe7,
  simpleBlock: 0xa3,
} as const;

const AUDIO_TRACK = 2;
const NANOSECONDS_PER_MS = 1_000_000;
const OPUS_SAMPLE_RATE = 48_000;
const SEEK_PRE_ROLL_NS = 80_000_000;
const CLUSTER_MS = 5_000;
const KEYFRAME = 0x80;
const WRITING_APP = "knots-demo-video";
const PRE_SKIP_OFFSET = 10;

function idBytes(id: number): Uint8Array {
  const bytes: number[] = [];
  for (let rest = id; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Uint8Array.from(bytes);
}

/** EBML's variable-length size: the shortest form, at most 8 bytes. */
export function sizeBytes(size: number): Uint8Array {
  for (let length = 1; length <= 8; length += 1) {
    if (size < 2 ** (7 * length) - 1) {
      const bytes = new Uint8Array(length);
      let rest = size;
      for (let index = length - 1; index >= 0; index -= 1) {
        bytes[index] = rest % 256;
        rest = Math.floor(rest / 256);
      }
      bytes[0] = (bytes[0] ?? 0) | (0x80 >> (length - 1));
      return bytes;
    }
  }
  throw new Error(`webm: an element of ${size} bytes is too large`);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function element(id: number, payload: Uint8Array): Uint8Array {
  return concat([idBytes(id), sizeBytes(payload.length), payload]);
}

function master(id: number, children: readonly Uint8Array[]): Uint8Array {
  return element(id, concat(children));
}

function uint(id: number, value: number): Uint8Array {
  const bytes: number[] = [];
  for (let rest = value; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return element(id, Uint8Array.from(bytes.length === 0 ? [0] : bytes));
}

function float(id: number, value: number): Uint8Array {
  const payload = new Uint8Array(8);
  new DataView(payload.buffer).setFloat64(0, value);
  return element(id, payload);
}

function text(id: number, value: string): Uint8Array {
  return element(id, new TextEncoder().encode(value));
}

/** The samples the decoder drops at the start (Opus pre-skip), from the `OpusHead`. */
export function preSkip(opusHead: Uint8Array): number {
  if (new TextDecoder().decode(opusHead.subarray(0, 8)) !== "OpusHead") {
    throw new Error("webm: the codec description is not an OpusHead");
  }
  return new DataView(opusHead.buffer, opusHead.byteOffset).getUint16(PRE_SKIP_OFFSET, true);
}

function simpleBlock(relativeMs: number, data: Uint8Array): Uint8Array {
  const header = new Uint8Array(4);
  const view = new DataView(header.buffer);
  header[0] = 0x81;
  view.setInt16(1, relativeMs);
  header[3] = KEYFRAME;
  return element(ID.simpleBlock, concat([header, data]));
}

function clusters(packets: readonly OpusPacket[]): Uint8Array[] {
  const out: Uint8Array[] = [];
  let start = 0;
  let blocks: Uint8Array[] = [];
  const close = (): void => {
    if (blocks.length > 0) out.push(master(ID.cluster, [uint(ID.timestamp, start), ...blocks]));
    blocks = [];
  };
  for (const packet of packets) {
    const ms = Math.round(packet.timestampUs / 1000);
    if (blocks.length === 0 || ms - start >= CLUSTER_MS) {
      close();
      start = ms;
    }
    blocks.push(simpleBlock(ms - start, packet.data));
  }
  close();
  return out;
}

export function opusWebm(track: OpusTrack): Uint8Array {
  if (track.sampleRate !== OPUS_SAMPLE_RATE) {
    throw new Error(`webm: Opus in WebM runs at ${OPUS_SAMPLE_RATE} Hz, not ${track.sampleRate}`);
  }
  const header = master(ID.ebml, [
    uint(ID.ebmlVersion, 1),
    uint(ID.ebmlReadVersion, 1),
    uint(ID.ebmlMaxIdLength, 4),
    uint(ID.ebmlMaxSizeLength, 8),
    text(ID.docType, "webm"),
    uint(ID.docTypeVersion, 4),
    uint(ID.docTypeReadVersion, 2),
  ]);
  const info = master(ID.info, [
    uint(ID.timestampScale, NANOSECONDS_PER_MS),
    float(ID.duration, track.durationSeconds * 1000),
    text(ID.muxingApp, WRITING_APP),
    text(ID.writingApp, WRITING_APP),
  ]);
  const codecDelayNs = Math.round((preSkip(track.opusHead) / OPUS_SAMPLE_RATE) * 1e9);
  const tracks = master(ID.tracks, [
    master(ID.trackEntry, [
      uint(ID.trackNumber, 1),
      uint(ID.trackUid, 1),
      uint(ID.trackType, AUDIO_TRACK),
      uint(ID.flagLacing, 0),
      text(ID.codecId, "A_OPUS"),
      element(ID.codecPrivate, track.opusHead),
      uint(ID.codecDelay, codecDelayNs),
      uint(ID.seekPreRoll, SEEK_PRE_ROLL_NS),
      master(ID.audio, [
        float(ID.samplingFrequency, track.sampleRate),
        uint(ID.channels, track.channels),
      ]),
    ]),
  ]);
  return concat([header, master(ID.segment, [info, tracks, ...clusters(track.packets)])]);
}
