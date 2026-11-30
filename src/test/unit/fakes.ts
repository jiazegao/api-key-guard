/**
 * Builds realistic-looking fake credentials at runtime. Test sources never contain a contiguous
 * key literal, so secret scanners (GitHub push protection, vsce's secretlint) stay quiet, while
 * the generated values still look random to the detector.
 */

export const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const LOWER = 'abcdefghijklmnopqrstuvwxyz';
export const DIGITS = '0123456789';
export const ALNUM = UPPER + LOWER + DIGITS;
export const HEX = '0123456789abcdef';
export const B64URL = ALNUM + '_-';
export const B64 = ALNUM + '+/';

/** mulberry32: tiny deterministic PRNG. */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let defaultRandom = prng(20261130);

export function resetFakes(seed = 20261130): void {
  defaultRandom = prng(seed);
}

export function rand(length: number, alphabet = ALNUM, random = defaultRandom): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[Math.floor(random() * alphabet.length)];
  }
  return out;
}

/** Joins parts so prefixes and bodies are never adjacent in source code. */
export const k = (...parts: string[]): string => parts.join('');

export function base64url(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

export function fakeJwt(payload: Record<string, unknown>): string {
  return [base64url({ alg: 'HS256', typ: 'JWT' }), base64url(payload), rand(43, B64URL)].join('.');
}

export function fakePem(kind = 'RSA PRIVATE KEY'): string {
  const lines = Array.from({ length: 6 }, () => rand(64, B64));
  return [`-----BEGIN ${kind}-----`, ...lines, `${rand(20, B64)}==`, `-----END ${kind}-----`].join('\n');
}
