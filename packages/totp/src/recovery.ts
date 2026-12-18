import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { encodeCrockford } from './base32.ts';

/** How many recovery codes `generateRecoveryCodes` makes by default. */
export const RECOVERY_CODE_COUNT = 10;

const MAX_COUNT = 20;
/** 10 random bytes = 80 bits = 16 Crockford base32 characters. */
const CODE_BYTES = 10;
const CODE_LENGTH = 16;
const CROCKFORD = /^[0-9A-HJKMNP-TV-Z]{16}$/;
/** rc1.<16-byte salt in hex>.<SHA-256 of the salt bytes and then the 16 normalised characters, in hex> */
const STORED = /^rc1\.([0-9a-f]{32})\.([0-9a-f]{64})$/;
const SALT_BYTES = 16;
/** Longer input is not a code typed by a person; bounds the work of normalising it. */
const MAX_INPUT = 256;
/** Whitespace, invisible format characters (zero-width space, soft hyphen, BOM) and dashes; the minus sign apart. */
const SEPARATOR = /[\s\p{Cf}\p{Pd}]/u;
const MINUS = String.fromCharCode(0x2212);
const LOOK_ALIKES: Record<string, string> = { O: '0', I: '1', L: '1' };

function digest(salt: Buffer, normalised: string): Buffer {
  return createHash('sha256').update(salt).update(normalised).digest();
}

/**
 * The 16 characters a typed code stands for, or null when it cannot be a recovery code. NFKC first (full-width forms
 * become ASCII), then separators are dropped and only ASCII letters are upper-cased: Unicode case rules would turn
 * other letters into code characters.
 */
function normalise(input: unknown): string | null {
  if (typeof input !== 'string' || input.length > MAX_INPUT) {
    return null;
  }
  let out = '';
  for (const character of input.normalize('NFKC')) {
    if (character === MINUS || SEPARATOR.test(character)) {
      continue;
    }
    const code = character.charCodeAt(0);
    const upper = code >= 0x61 && code <= 0x7a ? String.fromCharCode(code - 0x20) : character;
    out += LOOK_ALIKES[upper] ?? upper;
    if (out.length > CODE_LENGTH) {
      return null;
    }
  }
  return CROCKFORD.test(out) ? out : null;
}

/**
 * New recovery codes: show `codes` to the user once (`XXXX-XXXX-XXXX-XXXX`, 80 random bits each) and store only
 * `hashes` (`rc1.`, a random 16-byte salt and the SHA-256 of salt and code). A fast hash is enough for 80 random
 * bits; the salt keeps a dump of many users' hashes from being searched all at once.
 */
export function generateRecoveryCodes(count: number = RECOVERY_CODE_COUNT): {
  codes: string[];
  hashes: string[];
} {
  if (typeof count !== 'number' || !Number.isInteger(count) || count < 1 || count > MAX_COUNT) {
    throw new TypeError(`Recovery codes: count must be a whole number from 1 to ${MAX_COUNT}`);
  }
  const codes: string[] = [];
  const hashes: string[] = [];
  while (codes.length < count) {
    const normalised = encodeCrockford(randomBytes(CODE_BYTES));
    const code = normalised.match(/.{4}/g)?.join('-') ?? normalised;
    if (codes.includes(code)) {
      continue;
    }
    codes.push(code);
    const salt = randomBytes(SALT_BYTES);
    hashes.push(`rc1.${salt.toString('hex')}.${digest(salt, normalised).toString('hex')}`);
  }
  return { codes, hashes };
}

/**
 * The index of the stored hash a typed recovery code matches, or null. The input may be in any case, in full-width
 * forms, with whitespace, invisible characters and dashes anywhere, and `O`, `I`, `L` for `0`, `1`, `1`. Every
 * valid stored hash is compared in constant time, also after a match; damaged entries never match. Consuming the code (removing its hash
 * atomically) is up to the application.
 */
export function matchRecoveryCode(input: string, hashes: readonly string[]): number | null {
  const normalised = normalise(input);
  if (normalised === null) {
    return null;
  }
  let match: number | null = null;
  hashes.forEach((stored, index) => {
    const parts = typeof stored === 'string' ? STORED.exec(stored) : null;
    if (!parts) {
      return;
    }
    const [, salt = '', expected = ''] = parts;
    const typed = digest(Buffer.from(salt, 'hex'), normalised);
    if (timingSafeEqual(Buffer.from(expected, 'hex'), typed) && match === null) {
      match = index;
    }
  });
  return match;
}
