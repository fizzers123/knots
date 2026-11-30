import { deflateSync } from "node:zlib";

/**
 * Files for the attachment specs (ADR 0023), generated at run time: a "console screenshot"
 * PNG that carries EXIF (camera model and GPS position) and a text chunk, a minimal PDF and
 * the EICAR test file.
 *
 * The camera model and comment written into the PNG's metadata; never in a stored file.
 */
export const EXIF_CAMERA = "Example Camera 7";
export const PNG_COMMENT = "KNOTS e2e: GPS 47.3769 N 8.5417 E";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(data: Buffer): number {
  let c = 0xffffffff;
  for (const byte of data) c = (CRC_TABLE[(c ^ byte) & 0xff] ?? 0) ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type: string, data: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
}

const TIFF_TAG = { model: 0x0110, gpsInfo: 0x8825, gpsLatitudeRef: 0x0001, gpsLatitude: 0x0002 };
const TIFF_TYPE = { ascii: 2, long: 4, rational: 5 };
const IFD0_OFFSET = 8;
const MODEL_OFFSET = 38;
const GPS_IFD_OFFSET = 56;
const GPS_LATITUDE_OFFSET = 86;
const NO_NEXT_IFD = 0;

/**
 * A big-endian TIFF block: IFD0 with Model and a GPS IFD with latitude and its reference.
 * IFD0 at 8 holds two entries (Model, GPSInfo pointer), then the next IFD offset (0); the
 * model string sits at 38; the GPS IFD at 56 holds GPSLatitudeRef "N" inline and
 * GPSLatitude as three rationals at 86.
 */
function exifBlock(): Buffer {
  const model = Buffer.from(`${EXIF_CAMERA}\0`, "ascii");
  const out = Buffer.alloc(110);
  out.write("MM", 0, "ascii");
  out.writeUInt16BE(0x002a, 2);
  out.writeUInt32BE(IFD0_OFFSET, 4);
  out.writeUInt16BE(2, IFD0_OFFSET);
  out.writeUInt16BE(TIFF_TAG.model, 10);
  out.writeUInt16BE(TIFF_TYPE.ascii, 12);
  out.writeUInt32BE(model.length, 14);
  out.writeUInt32BE(MODEL_OFFSET, 18);
  out.writeUInt16BE(TIFF_TAG.gpsInfo, 22);
  out.writeUInt16BE(TIFF_TYPE.long, 24);
  out.writeUInt32BE(1, 26);
  out.writeUInt32BE(GPS_IFD_OFFSET, 30);
  out.writeUInt32BE(NO_NEXT_IFD, 34);
  model.copy(out, MODEL_OFFSET);
  out.writeUInt16BE(2, GPS_IFD_OFFSET);
  out.writeUInt16BE(TIFF_TAG.gpsLatitudeRef, 58);
  out.writeUInt16BE(TIFF_TYPE.ascii, 60);
  out.writeUInt32BE(2, 62);
  out.write("N\0", 66, "ascii");
  out.writeUInt16BE(TIFF_TAG.gpsLatitude, 70);
  out.writeUInt16BE(TIFF_TYPE.rational, 72);
  out.writeUInt32BE(3, 74);
  out.writeUInt32BE(GPS_LATITUDE_OFFSET, 78);
  out.writeUInt32BE(NO_NEXT_IFD, 82);
  const rationals: [number, number][] = [
    [47, 1],
    [22, 1],
    [3684, 100],
  ];
  rationals.forEach(([numerator, denominator], i) => {
    out.writeUInt32BE(numerator, GPS_LATITUDE_OFFSET + i * 8);
    out.writeUInt32BE(denominator, GPS_LATITUDE_OFFSET + 4 + i * 8);
  });
  return out;
}

/** Each PNG scanline starts with its filter type byte, left at 0 (None). */
const FILTER_TYPE_BYTES = 1;
const RGB_BYTES = 3;
/** IHDR after width and height: 8 bit, truecolour, deflate, filter method 0, no interlace. */
const IHDR_FORMAT = [8, 2, 0, 0, 0];

/** A 480×270 RGB "console": dark background, a header bar and coloured log lines. */
export function screenshotPng(): Buffer {
  const width = 480;
  const height = 270;
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y += 1) {
    const row = Buffer.alloc(FILTER_TYPE_BYTES + width * RGB_BYTES);
    for (let x = 0; x < width; x += 1) {
      let rgb: [number, number, number] = [24, 28, 36];
      if (y < 24) rgb = [46, 125, 50];
      else if (y % 18 < 8 && x > 16 && x < 16 + ((y * 37) % 420)) {
        rgb = y % 54 < 18 ? [229, 115, 115] : [200, 210, 220];
      }
      row.set(rgb, FILTER_TYPE_BYTES + x * RGB_BYTES);
    }
    rows.push(row);
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header.set(IHDR_FORMAT, 8);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("eXIf", exifBlock()),
    chunk("tEXt", Buffer.from(`Comment\0${PNG_COMMENT}`, "latin1")),
    chunk("IDAT", deflateSync(Buffer.concat(rows))),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

/** The chunk types of a PNG, in order (`IHDR`, `IDAT`, …). */
export function pngChunkTypes(data: Buffer): string[] {
  const types: string[] = [];
  let offset = 8;
  while (offset + 8 <= data.length) {
    const length = data.readUInt32BE(offset);
    types.push(data.toString("ascii", offset + 4, offset + 8));
    offset += 12 + length;
  }
  return types;
}

/** A minimal, valid one-page PDF ending in `%%EOF`. */
export function reportPdf(): Buffer {
  return Buffer.from(
    "%PDF-1.7\n" +
      "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
      "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
      "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\n" +
      "trailer\n<< /Root 1 0 R >>\n%%EOF\n",
    "ascii",
  );
}

/**
 * The EICAR anti-virus test file, built from pieces at run time, so no file of the
 * repository is an EICAR file (and no scanner flags the checkout).
 */
export function eicar(): Buffer {
  const pieces = [
    "X5O!P%@AP[4",
    "\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-",
    "TEST-FILE!$H+H*",
  ];
  return Buffer.from(pieces.join(""), "ascii");
}
