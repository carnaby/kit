import { secretValueIssue } from './issues.ts';
import type { SecretPlacement } from './types.ts';

/** How many characters (code points) of a secret a hint shows. */
export const SECRET_HINT_LENGTH = 4;
/** Shortest value, in code points, that gets a hint: at least 16 characters stay hidden. */
export const SECRET_HINT_MIN_VALUE = 20;

/**
 * The last 4 characters of an HTTP secret for a settings screen, or null. Compute it when the value is written, from
 * the value the user just entered, never by decrypting a stored one. SMTP passwords are chosen by people and never
 * get a hint; neither does a value shorter than 20 characters or one the binding would refuse. The hint is a help for
 * people, not proof of which value is stored.
 */
export function secretHint(
  value: string,
  target: { kind: 'smtp' } | { kind: 'http'; placement: SecretPlacement },
): string | null {
  if (target.kind !== 'http' || secretValueIssue(value, target) !== null) {
    return null;
  }
  const characters = Array.from(value);
  if (characters.length < SECRET_HINT_MIN_VALUE) {
    return null;
  }
  return characters.slice(-SECRET_HINT_LENGTH).join('');
}

function isPrintableAsciiHint(hint: unknown): hint is string {
  if (typeof hint !== 'string' || hint.length !== SECRET_HINT_LENGTH) {
    return false;
  }
  for (let i = 0; i < hint.length; i += 1) {
    const code = hint.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

/**
 * A hint as shown to people: `…a3f9`. Only what `secretHint` produces is accepted, 4 printable ASCII characters;
 * anything else (a control character, a direction override, a hint edited in the database) is refused with a
 * `TypeError`. Still escape it like any text you put in a page.
 */
export function formatSecretHint(hint: string): string {
  if (!isPrintableAsciiHint(hint)) {
    throw new TypeError('formatSecretHint: a hint is exactly 4 printable ASCII characters');
  }
  return `…${hint}`;
}
