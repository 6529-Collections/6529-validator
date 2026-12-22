// The day's picture and its name (UI-SPEC §2.4), and the key code's
// stripes. Pure functions of the bytes: the same root gives the same
// picture and name on every validator. Frozen for network
// 6529-validator-1; node_api::hex holds the Rust copy of the name and the
// shared vectors (a node-ui test compares the word lists).

import { h, s, hex, keyCode } from "./lib.js";

const bytes = (x) => { const t = hex(x), b = []; for (let i = 0; i + 1 < t.length; i += 2) b.push(parseInt(t.substr(i, 2), 16)); return b; };
const nibs = (x) => hex(x).split("").map((c) => parseInt(c, 16));

export const ADJ = ["Quiet", "Bright", "Slow", "Hidden", "Golden", "Silver", "Velvet", "Paper", "Copper", "Wild", "Gentle", "Northern",
  "Southern", "Open", "Patient", "Distant", "Early", "Late", "Lucky", "Honest", "Tidal", "Woven", "Painted", "Steady", "Clear",
  "Folded", "Sunlit", "Moonlit", "Salt", "Cedar", "Indigo", "Coral"];
export const NOUN = ["Lantern", "Harbor", "Orchard", "Meadow", "Comet", "Anchor", "Ledger", "Compass", "Willow", "Lighthouse", "River",
  "Garden", "Atlas", "Beacon", "Canyon", "Delta", "Ember", "Feather", "Glacier", "Hollow", "Island", "Juniper", "Kestrel", "Lagoon",
  "Mosaic", "Nebula", "Oasis", "Pebble", "Quarry", "Ridge", "Summit", "Thistle", "Valley", "Window", "Archive", "Bridge", "Cathedral",
  "Dune", "Echo", "Fjord", "Grove", "Horizon", "Inlet", "Journal", "Kite", "Loom", "Mill", "Nest", "Obelisk", "Prism", "Quilt", "Reef",
  "Sail", "Tower", "Umbra", "Vessel", "Wharf", "Yarrow", "Zephyr", "Signal", "Spiral", "Fresco", "Tapestry", "Marble"];

// A memorable handle for a root, never the check itself: 0xdbc6…9273 →
// "Moonlit Ledger". The hex is always shown beside it.
export function rootName(root) {
  const b = bytes(root);
  return b.length < 2 ? "" : ADJ[b[0] % 32] + " " + NOUN[b[1] % 64];
}

// Four solid segments with gaps, equal lightness (16 pastel
// stripes read as a glitched barcode at 56 x 22). Each is drawn from two
// of the key code's own 8 characters, in order, so the bars and the
// characters beside them say the same thing (the bars
// came from the key's first 16 digits, the code is its last 8).
export function stripes(x, w = 64, ht = 26, cls = "") {
  const n = nibs(keyCode(x)), gap = w * 0.06, sw = (w - 3 * gap) / 4;
  const seg = [0, 1, 2, 3].map((i) => (n[i * 2] || 0) * 16 + (n[i * 2 + 1] || 0));
  return s("svg", { class: `stripes ${cls}`.trim(), viewBox: `0 0 ${w} ${ht}`, preserveAspectRatio: "none", "aria-hidden": "true" },
    seg.map((v, i) => s("rect", { x: (i * (sw + gap)).toFixed(2), y: 0, width: sw.toFixed(2), height: ht, rx: (ht * 0.18).toFixed(1), fill: `oklch(66% 0.08 ${((v / 256) * 360).toFixed(1)})` })));
}

// The key code as set everywhere, at one size (B71): stripes, then the 8 characters.
export function keycode(pubkey) {
  return h("span.keycode", stripes(pubkey), h("span", keyCode(pubkey)));
}

// Two hue families at ~60% chroma, never in "your" blue band (oklch hue
// 230-300), so the picture never competes with your bead.
export const hueOf = (b0) => (300 + (b0 / 255) * 290) % 360;
const away = (x) => (x >= 225 && x <= 305 ? (x + 95) % 360 : x);

// The picture as an SVG group centred on 0,0 with radius R. o.bare: no
// hairline round its edge, for a ring that draws its own arc there
// (the arc and the hairline read as a target, 30 px apart).
export function rosette(root, R, o = {}) {
  const n = nibs(root), b = bytes(root);
  const h0 = hueOf(b[0] || 0), h1 = away((h0 + 150) % 360);
  const bar = (a, r0, r1, w, col, o) => {
    const rad = (a * Math.PI) / 180, c = Math.cos(rad), sn = Math.sin(rad);
    return s("line", { x1: (c * r0).toFixed(2), y1: (sn * r0).toFixed(2), x2: (c * r1).toFixed(2), y2: (sn * r1).toFixed(2), stroke: col, "stroke-width": w.toFixed(2), "stroke-linecap": "round", opacity: o });
  };
  const bars = [];
  // outer ring: 64 bars, one per hex digit; short, so the ring and your
  // bead stay the loudest things on screen
  const w1 = Math.max(1, ((2 * Math.PI * R * 0.62) / 64) * 0.46);
  for (let i = 0; i < 64; i++) {
    const v = n[i] || 0;
    const hue = (h0 + (v / 15 - 0.5) * 24 + 360) % 360;
    bars.push(bar(-90 + i * (360 / 64), R * 0.52, R * (0.6 + 0.26 * (v / 15)), w1, `oklch(${(70 + v * 0.5).toFixed(1)}% 0.085 ${hue.toFixed(1)})`, 0.92));
  }
  // inner ring: 32 bars, one per byte, in the second family
  const w2 = Math.max(1, ((2 * Math.PI * R * 0.3) / 32) * 0.48);
  for (let i = 0; i < 32; i++) {
    const v = b[i] || 0;
    bars.push(bar(-90 + (i + 0.5) * (360 / 32), R * 0.2, R * (0.27 + 0.16 * (v / 255)), w2, `oklch(82% 0.06 ${((h1 + (v / 255 - 0.5) * 20) % 360).toFixed(1)})`, 0.9));
  }
  bars.push(s("circle", { r: (R * 0.12).toFixed(1), fill: `oklch(84% 0.06 ${h1.toFixed(0)})`, opacity: ".92" }));
  if (!o.bare) bars.push(s("circle", { r: (R * 0.97).toFixed(1), fill: "none", stroke: `oklch(72% 0.08 ${h0.toFixed(0)})`, "stroke-width": Math.max(0.8, R * 0.008).toFixed(2), opacity: ".3" }));
  return s("g", { class: "pic" },
    s("circle", { r: R.toFixed(1), class: "pic-disk" }),
    s("circle", { r: R.toFixed(1), fill: `oklch(60% 0.05 ${h0.toFixed(0)})`, opacity: ".10" }),
    s("g", { class: "pic-bars" }, bars));
}

// The picture alone, size x size.
export function rosetteSvg(root, size = 64, cls = "ros", label) {
  return s("svg", { class: cls || null, viewBox: `${-size / 2} ${-size / 2} ${size} ${size}`, role: label ? "img" : null, "aria-label": label || null, "aria-hidden": label ? null : "true" }, rosette(root, size / 2));
}
