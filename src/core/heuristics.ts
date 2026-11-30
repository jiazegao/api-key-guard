/**
 * Text heuristics used to tell real secrets apart from placeholders, identifiers, paths and prose.
 * Everything here is pure and cheap; it runs on every candidate match.
 */

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  let total = 0;
  for (const ch of s) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
    total++;
  }
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / total;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Size of the smallest common alphabet the string fits in (hex, base36, base62, base64…). */
export function alphabetSize(s: string): number {
  if (/^\d+$/.test(s)) {
    return 10;
  }
  if (/^[0-9a-f]+$/.test(s) || /^[0-9A-F]+$/.test(s)) {
    return 16;
  }
  if (/^[0-9a-z]+$/.test(s) || /^[0-9A-Z]+$/.test(s)) {
    return 36;
  }
  if (/^[0-9A-Za-z]+$/.test(s)) {
    return 62;
  }
  return 64;
}

/**
 * Entropy as a fraction of the most a string of this length and alphabet could have.
 * A fixed bits-per-char cut-off would reject ~5% of genuine 32-char hex keys (their expected
 * entropy is only ~3.66 bits), while this stays near 0.9 for any random token.
 */
export function relativeEntropy(s: string): number {
  const max = Math.log2(Math.min(s.length, alphabetSize(s)));
  return max > 0 ? shannonEntropy(s) / max : 0;
}

export const hasDigit = (s: string): boolean => /\d/.test(s);
export const hasLetter = (s: string): boolean => /[A-Za-z]/.test(s);
export const hasUpper = (s: string): boolean => /[A-Z]/.test(s);
export const hasLower = (s: string): boolean => /[a-z]/.test(s);

/**
 * Fraction of the alphanumeric characters that sit in pronounceable letter runs of 3+ letters
 * ("get", "Api", "Vault", "UNCASED"): runs split at case changes that contain a vowel, have no
 * 4-consonant cluster and no 3-vowel cluster. Human-chosen identifiers, slugs and passphrases
 * score 0.7–1.0; random tokens rarely exceed 0.8 (measured: <0.01% of 32-char base62 tokens,
 * ~0.4% of 16–20-char ones).
 */
export function wordiness(s: string): number {
  const alnum = s.replace(/[^A-Za-z0-9]/g, '').length;
  if (alnum === 0) {
    return 1;
  }
  let inWords = 0;
  for (const m of s.matchAll(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g)) {
    const run = m[0].toLowerCase();
    if (run.length >= 3 && /[aeiouy]/.test(run) && !/[^aeiouy]{4}/.test(run) && !/[aeiouy]{3}/.test(run)) {
      inWords += run.length;
    }
  }
  return inWords / alnum;
}

// Words of 5+ letters are vanishingly unlikely inside a random token, so they may appear anywhere
// (this also catches AWS's documented "…EXAMPLEKEY" secret). Short words need word boundaries,
// otherwise roughly 1 in 5,000 long random keys would contain "your"/"fake"/"todo" by chance.
const PLACEHOLDER_LONG_WORD_RE =
  /example|sample|placeholder|change[_-]?me|replace[_-]?(?:me|with)|dummy|redacted|insert|lorem|not[_-]?a[_-]?real/;
const PLACEHOLDER_SHORT_WORD_RE = /(?:^|[^a-z0-9])(?:your|fake|todo|demo)(?![a-z0-9])/;
const PLACEHOLDER_SHAPE_RE = /x{6,}|\*{3,}|\.{3}|…|<[^>]*>|\$\{|\{\{|%s/i;

function hasSequentialRun(s: string, runLength: number): boolean {
  const lower = s.toLowerCase();
  let run = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const cur = lower.charCodeAt(i);
    const isAlnum = (c: number) => (c >= 48 && c <= 57) || (c >= 97 && c <= 122);
    if (isAlnum(prev) && isAlnum(cur) && cur === prev + 1) {
      run++;
      if (run >= runLength) {
        return true;
      }
    } else {
      run = 1;
    }
  }
  return false;
}

/**
 * True for values that are obviously not real credentials: "YOUR_API_KEY", "sk-xxxx…",
 * AWS's documented AKIA…EXAMPLE key, "<token>", "${TOKEN}", "123456…", "abab…" and so on.
 */
export function looksLikePlaceholder(s: string): boolean {
  const lower = s.toLowerCase();
  if (PLACEHOLDER_LONG_WORD_RE.test(lower) || PLACEHOLDER_SHORT_WORD_RE.test(lower) || PLACEHOLDER_SHAPE_RE.test(s)) {
    return true;
  }
  if (/(.)\1{5,}/.test(s)) {
    return true; // aaaaaa, 000000
  }
  if (/(.{2,8})\1{3,}/.test(s)) {
    return true; // abababab, a1b2a1b2a1b2a1b2
  }
  return hasSequentialRun(s, 6); // 123456, abcdef
}

/**
 * Single-case words joined by separators: `token_sha256_to_refresh`, `my-dev-token-2024`,
 * `SHA256_TOKEN_TO_REFRESH`. (Random tokens mix case or have no wordy segments; UUIDs and
 * hex groups have low {@link wordiness} and are not treated as slugs.)
 */
export function looksLikeSlug(s: string): boolean {
  const singleCase = /^[a-z0-9]+(?:[_.-][a-z0-9]+){2,}$/.test(s) || /^[A-Z0-9]+(?:[_.-][A-Z0-9]+){2,}$/.test(s);
  return singleCase && wordiness(s) >= 0.5;
}

/** `process.env.FOO`, `settings.api.key`, `os.environ` … (member-access chains, not literals). */
export function isDottedIdentifier(s: string): boolean {
  return /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(s);
}

/** Paths, URLs, e-mail addresses and file names are references to secrets, not secrets. */
export function looksLikeReference(s: string): boolean {
  return (
    s.includes('://') ||
    /^(?:\/|\.{1,2}\/|~\/|[A-Za-z]:[\\/])/.test(s) ||
    /^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(s) ||
    /\.(?:json|ya?ml|txt|pem|key|crt|cer|p12|pfx|env|ini|cfg|conf|toml|xml|js|ts|py|rb|go|java|sh)$/i.test(s) ||
    /^[$%]/.test(s) ||
    /^\$?\{/.test(s)
  );
}

/** Password-hash formats (bcrypt, argon2, scrypt, crypt) — sensitive-ish, but not API keys. */
export function looksLikeHash(s: string): boolean {
  return /^\$(?:2[abxy]?|argon2(?:id|i|d)?|scrypt|[156])\$/.test(s);
}

export interface RandomnessOptions {
  minLength?: number;
  /** Minimum {@link relativeEntropy}, 0–1. */
  minEntropy?: number;
  /** Require upper case, lower case and digits (rules out hex, UUIDs and most words). */
  requireMixedCase?: boolean;
  maxWordiness?: number;
}

/**
 * Generic "does this look like a machine-generated secret?" test, used by the context-based
 * rules that have no provider prefix to anchor on.
 */
export function looksRandom(s: string, opts: RandomnessOptions = {}): boolean {
  const { minLength = 16, minEntropy = 0.7, requireMixedCase = false, maxWordiness = 0.8 } = opts;
  if (s.length < minLength) {
    return false;
  }
  if (!hasLetter(s)) {
    return false;
  }
  // ~0.4% of random 32-char base62 keys contain no digit, so long mixed-case strings qualify too.
  if (!hasDigit(s) && !(s.length >= 20 && hasUpper(s) && hasLower(s))) {
    return false;
  }
  if (requireMixedCase && !(hasUpper(s) && hasLower(s))) {
    return false;
  }
  if (relativeEntropy(s) < minEntropy) {
    return false;
  }
  if (wordiness(s) > maxWordiness) {
    return false;
  }
  return !(
    looksLikePlaceholder(s) ||
    looksLikeSlug(s) ||
    isDottedIdentifier(s) ||
    looksLikeReference(s) ||
    looksLikeHash(s)
  );
}

/** Very common passwords and default credentials that show up in docs and local dev configs. */
export const TRIVIAL_PASSWORDS = new Set([
  'password',
  'passw0rd',
  'pass',
  'passwd',
  'secret',
  'changeme',
  'admin',
  'root',
  'toor',
  'guest',
  'test',
  'testing',
  'postgres',
  'mysql',
  'redis',
  'mongo',
  'example',
  'default',
  'letmein',
  'qwerty',
  'hunter2',
  'user',
  'username',
  'pwd',
]);
