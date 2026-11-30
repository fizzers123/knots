const SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
/** The first chunk of a PNG is IHDR, 13 bytes long. */
const IHDR_LENGTH = 13;

export interface PngInfo {
  width: number;
  height: number;
  bytes: number;
}

function decode(base64: string): Uint8Array | undefined {
  if (base64.length % 4 !== 0 || !BASE64_RE.test(base64)) return undefined;
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return undefined;
  }
}

function uint32(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] ?? 0) * 0x1000000 +
    ((bytes[offset + 1] ?? 0) << 16) +
    ((bytes[offset + 2] ?? 0) << 8) +
    (bytes[offset + 3] ?? 0)
  );
}

/**
 * Width, height and size of a valid PNG, or `undefined` for anything else. Checks a notebook
 * image output before anything is said about it: the contract allows only PNG, so the bytes
 * must decode as base64 and start with the PNG signature and an IHDR chunk. Anything else
 * (an SVG, HTML, a GIF) is treated as an invalid output.
 *
 * The strict CSP (`img-src 'self'`, apps/web/index.html) allows neither `data:` nor `blob:`
 * images, so a valid PNG is described as text and never displayed.
 */
export function inspectPng(base64: string | null | undefined): PngInfo | undefined {
  if (base64 == null || base64 === "") return undefined;
  const bytes = decode(base64);
  if (bytes === undefined || bytes.length < 33) return undefined;
  if (!SIGNATURE.every((byte, i) => bytes[i] === byte)) return undefined;
  const firstChunk = String.fromCharCode(
    bytes[12] ?? 0,
    bytes[13] ?? 0,
    bytes[14] ?? 0,
    bytes[15] ?? 0,
  );
  if (uint32(bytes, 8) !== IHDR_LENGTH || firstChunk !== "IHDR") return undefined;
  const width = uint32(bytes, 16);
  const height = uint32(bytes, 20);
  if (width === 0 || height === 0) return undefined;
  return { width, height, bytes: bytes.length };
}
