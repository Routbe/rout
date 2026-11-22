/**
 * Deterministic title width as search engines draw it: Arial at 20 px
 * (the SERP title face). Widths are Arial's advance widths in 1/1000 em,
 * so the result never depends on a browser, font install or platform.
 * Accented letters measure as their base letter; East Asian wide and
 * full-width characters count as 1 em; anything unknown counts as a digit.
 */
export const TITLE_FONT_PX = 20;
export const TITLE_MAX_PX = 580;

const ASCII: Record<string, number> = {
  " ": 278, "!": 278, '"': 355, "#": 556, $: 556, "%": 889, "&": 667, "'": 191, "(": 333, ")": 333,
  "*": 389, "+": 584, ",": 278, "-": 333, ".": 278, "/": 278, ":": 278, ";": 278, "<": 584, "=": 584,
  ">": 584, "?": 556, "@": 1015, "[": 278, "\\": 278, "]": 278, "^": 469, _: 556, "`": 333, "{": 334,
  "|": 260, "}": 334, "~": 584,
  A: 667, B: 667, C: 722, D: 722, E: 667, F: 611, G: 778, H: 722, I: 278, J: 500, K: 667, L: 556, M: 833,
  N: 722, O: 778, P: 667, Q: 778, R: 722, S: 667, T: 611, U: 722, V: 667, W: 944, X: 667, Y: 667, Z: 611,
  a: 556, b: 556, c: 500, d: 556, e: 556, f: 278, g: 556, h: 556, i: 222, j: 222, k: 500, l: 222, m: 833,
  n: 556, o: 556, p: 556, q: 556, r: 333, s: 500, t: 278, u: 556, v: 500, w: 722, x: 500, y: 500, z: 500,
};
for (const d of "0123456789") ASCII[d] = 556;

const EXTRA: Record<string, number> = {
  "—": 1000, "–": 556, "·": 278, "…": 1000, "‘": 222, "’": 222, "“": 333, "”": 333, "«": 556, "»": 556,
  "€": 556, "©": 737, "®": 737, "™": 1000, "•": 350, "ß": 611, "æ": 889, "Æ": 1000, "ø": 611, "Ø": 778,
  "œ": 944, "Œ": 1000, "\u00a0": 278,
};

const DEFAULT = 556;
const WIDE = /[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe4f\uff00-\uff60\uffe0-\uffe6]/u;

function unitsOf(ch: string): number {
  const direct = ASCII[ch] ?? EXTRA[ch];
  if (direct !== undefined) return direct;
  if (WIDE.test(ch)) return 1000;
  const base = ch.normalize("NFD").replace(/\p{M}+/gu, "");
  if (base && base !== ch) return [...base].reduce((n, c) => n + (ASCII[c] ?? EXTRA[c] ?? DEFAULT), 0);
  if (/\p{M}/u.test(ch)) return 0;
  return DEFAULT;
}

/** Rendered width of `text` in px at the SERP title size (rounded to 0.01 px). */
export function titlePixelWidth(text: string, fontPx: number = TITLE_FONT_PX): number {
  let units = 0;
  for (const ch of text.normalize("NFC")) units += unitsOf(ch);
  return Math.round(units * fontPx * 100 / 1000) / 100;
}

export const titleFitsPixels = (text: string) => titlePixelWidth(text) <= TITLE_MAX_PX;
