// Low-res photo encoder for CHAINBOARD photo posts (Node, uses the sharp npm package).
// encodeLowRes(input, {maxSide=192, targetBytes=5000, square=false}) -> {bytes, width, height, quality, mime:"image/webp", ...}
//   - square: true (profile photos) crops the centre square of the shorter side and scales it to at most maxSide px
//     (fit "cover", position "centre", never upscaled); the default (false) keeps the whole picture (fit "inside").
//   - auto-rotates (EXIF), downscales so the longest side <= maxSide (never upscales), strips ALL metadata (EXIF/GPS/ICC),
//   - binary-searches the WebP quality for the largest output <= targetBytes; if even quality 1 is too big it shrinks the
//     longest side by 15% and searches again. Deterministic for the same input + options (resume relies on that).
//   - only JPEG, PNG, GIF, WebP and AVIF are accepted. The type is read from the file's first bytes before sharp sees
//     it, so files in other formats (SVG, PDF, TIFF, HEIC, RAW, ...) never reach libvips's parsers, where most
//     image-library bugs live.
"use strict";
const MAX_MEDIA = 9600;
const ACCEPTED = "JPEG, PNG, GIF, WebP or AVIF";

// Image type from the leading bytes, or null. AVIF is an ISO-BMFF file whose ftyp box names the avif/avis brand.
function sniffImageType(b) {
  const s = (from, to) => b.toString("latin1", from, to);
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "jpeg";
  if (b.length >= 8 && s(0, 8) === "\x89PNG\r\n\x1a\n") return "png";
  if (b.length >= 6 && (s(0, 6) === "GIF87a" || s(0, 6) === "GIF89a")) return "gif";
  if (b.length >= 12 && s(0, 4) === "RIFF" && s(8, 12) === "WEBP") return "webp";
  if (b.length >= 12 && s(4, 8) === "ftyp" && (s(8, 12) === "avif" || s(8, 12) === "avis")) return "avif";
  return null;
}

async function encodeLowRes(input, { maxSide = 192, targetBytes = 5000, minQuality = 1, maxQuality = 92, effort = 6, square = false } = {}) {
  const sharp = require("sharp");
  if (!Number.isInteger(targetBytes) || targetBytes < 64 || targetBytes > MAX_MEDIA) throw new Error(`target bytes must be 64..${MAX_MEDIA}`);
  if (!Number.isInteger(maxSide) || maxSide < 8 || maxSide > 4096) throw new Error("max side must be 8..4096");
  if (!(input instanceof Uint8Array)) throw new Error("pass the image file's bytes (a Buffer), not a path");
  input = Buffer.isBuffer(input) ? input : Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  const type = sniffImageType(input);
  if (!type) throw new Error(`not a ${ACCEPTED} file`);
  const src = await sharp(input).metadata();
  // sharp must agree with the sniffed type (it reports AVIF as heif with av1 compression).
  const agrees = type === "avif" ? src.format === "heif" && src.compression === "av1" : src.format === type;
  if (!agrees) throw new Error(`the file starts like ${type} but decodes as ${src.format}; use a plain ${ACCEPTED} file`);
  // square (profile photos): a centre crop of the shorter side, at most maxSide px and never upscaled. EXIF orientations
  // 5-8 swap width and height, but the shorter side is the same either way.
  const shortSide = Math.min(src.width || 0, src.height || 0);
  if (square && !(shortSide >= 1)) throw new Error("cannot read the image size");
  let side = square ? Math.min(maxSide, shortSide) : maxSide, tries = 0;
  for (;;) {
    const base = square
      ? sharp(input).rotate().resize({ width: side, height: side, fit: "cover", position: "centre" })
      : sharp(input).rotate().resize({ width: side, height: side, fit: "inside", withoutEnlargement: true });
    const enc = (q) => base.clone().webp({ quality: q, effort, smartSubsample: true }).toBuffer({ resolveWithObject: true });
    let lo = minQuality, hi = maxQuality, best = null;
    while (lo <= hi) {
      const q = (lo + hi) >> 1;
      const r = await enc(q);
      tries++;
      if (r.data.length <= targetBytes) { best = { q, r }; lo = q + 1; } else hi = q - 1;
    }
    if (best) {
      return { bytes: best.r.data, width: best.r.info.width, height: best.r.info.height, quality: best.q, mime: "image/webp",
        maxSide: side, targetBytes, encodeTries: tries, source: { width: src.width, height: src.height, format: src.format },
        ...(square ? { square: true } : null) };
    }
    side = Math.floor(side * 0.85);
    if (side < (square ? 1 : 8)) throw new Error(`cannot fit the image into ${targetBytes} bytes`);
  }
}

module.exports = { encodeLowRes, sniffImageType };
