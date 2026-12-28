// Generates icon.png (256x256) for the VS Code extension with no
// dependencies, so the repository carries no binary asset. Runs
// automatically through the `vscode:prepublish` script when packaging
// or publishing with vsce; run it by hand with `node tools/make-icon.mjs`.
// The Marketplace requires a PNG icon (SVG is refused), at least 128x128.
import { deflateSync } from "node:zlib";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SIZE = 256;
const SS = 3; // supersamples per axis, for anti-aliasing

// Shield outline as a polygon, sampled along two quadratic curves.
function shieldPolygon() {
  const pts = [];
  const quad = (p0, p1, p2, n) => {
    for (let i = 0; i < n; i++) {
      const t = i / n;
      const a = (1 - t) * (1 - t);
      const b = 2 * (1 - t) * t;
      const c = t * t;
      pts.push([a * p0[0] + b * p1[0] + c * p2[0], a * p0[1] + b * p1[1] + c * p2[1]]);
    }
  };
  quad([128, 38], [168, 56], [188, 62], 6); // top edge, right half
  quad([188, 62], [190, 150], [128, 218], 12); // right side to the point
  quad([128, 218], [66, 150], [68, 62], 12); // point up the left side
  quad([68, 62], [88, 56], [128, 38], 6); // top edge, left half
  return pts;
}
const SHIELD = shieldPolygon();
const CHECK = [
  [94, 130],
  [117, 154],
  [166, 94],
];

function distToSegment(px, py, [ax, ay], [bx, by]) {
  const dx = bx - ax;
  const dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function insidePolygon(px, py, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) {
      inside = !inside;
    }
  }
  return inside;
}

const BG = [16, 24, 32, 255]; // #101820, matches galleryBanner
const SHIELD_FILL = [5, 46, 22, 255]; // deep green
const SHIELD_EDGE = [34, 197, 94, 255]; // green, matches the Action branding
const CHECK_COLOR = [240, 253, 244, 255];

function sample(x, y) {
  // Rounded-square background, radius 48.
  const r = 48;
  const cx = Math.max(r, Math.min(SIZE - r, x));
  const cy = Math.max(r, Math.min(SIZE - r, y));
  if (Math.hypot(x - cx, y - cy) > r) return [0, 0, 0, 0];

  let color = BG;
  if (insidePolygon(x, y, SHIELD)) color = SHIELD_FILL;
  let edge = Infinity;
  for (let i = 0; i < SHIELD.length; i++) {
    edge = Math.min(edge, distToSegment(x, y, SHIELD[i], SHIELD[(i + 1) % SHIELD.length]));
  }
  if (edge <= 5) color = SHIELD_EDGE;
  const check = Math.min(
    distToSegment(x, y, CHECK[0], CHECK[1]),
    distToSegment(x, y, CHECK[1], CHECK[2]),
  );
  if (check <= 8) color = CHECK_COLOR;
  return color;
}

const raw = Buffer.alloc(SIZE * (1 + SIZE * 4));
for (let y = 0; y < SIZE; y++) {
  const row = y * (1 + SIZE * 4);
  raw[row] = 0; // filter: none
  for (let x = 0; x < SIZE; x++) {
    const acc = [0, 0, 0, 0];
    for (let sy = 0; sy < SS; sy++) {
      for (let sx = 0; sx < SS; sx++) {
        const c = sample(x + (sx + 0.5) / SS, y + (sy + 0.5) / SS);
        for (let k = 0; k < 4; k++) acc[k] += c[k];
      }
    }
    const o = row + 1 + x * 4;
    for (let k = 0; k < 4; k++) raw[o + k] = Math.round(acc[k] / (SS * SS));
  }
}

// Minimal PNG encoder: IHDR + IDAT (zlib) + IEND, with CRC-32.
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "ascii");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}
const ihdr = Buffer.alloc(13);
ihdr.writeUInt32BE(SIZE, 0);
ihdr.writeUInt32BE(SIZE, 4);
ihdr[8] = 8; // bit depth
ihdr[9] = 6; // color type: RGBA
const png = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  chunk("IHDR", ihdr),
  chunk("IDAT", deflateSync(raw, { level: 9 })),
  chunk("IEND", Buffer.alloc(0)),
]);

const outPath = join(dirname(fileURLToPath(import.meta.url)), "..", "icon.png");
writeFileSync(outPath, png);
console.log(`wrote ${outPath} (${SIZE}x${SIZE}, ${png.length} bytes)`);
