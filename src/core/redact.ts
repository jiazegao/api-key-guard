import { createHash } from 'crypto';

/**
 * Stable, non-reversible identifier for a secret value. This is the only form in which a
 * secret is ever persisted (for "Not a Secret" allowlisting) or compared across documents.
 */
export function fingerprint(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex').slice(0, 32);
}

/**
 * Display form of a secret for notifications and logs: at most a quarter of the value (and
 * never more than 6 characters) is shown, so the result is useful for recognising which key
 * was found without disclosing it.
 */
export function redact(secret: string): string {
  const chars = Array.from(secret);
  if (secret.startsWith('-----BEGIN')) {
    const header = /^-----BEGIN [A-Z0-9 ]*-----/.exec(secret);
    return `${header ? header[0] : '-----BEGIN'}… (${chars.length} chars)`;
  }
  const visible = Math.min(6, Math.floor(chars.length / 4));
  return `${chars.slice(0, visible).join('')}… (${chars.length} chars)`;
}
