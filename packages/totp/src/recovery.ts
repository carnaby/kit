import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { encodeCrockford } from './base32.ts';

/** How many recovery codes `generateRecoveryCodes` makes by default. */
export const RECOVERY_CODE_COUNT = 10;

const MAX_COUNT = 20;
/** 10 random bytes = 80 bits = 16 Crockford base32 characters. */
const CODE_BYTES = 10;
const CODE_LENGTH = 16;
const CROCKFORD = /^[0-9A-HJKMNP-TV-Z]{16}$/;
const STORED = /^rc1\.[0-9a-f]{64}$/;
/** Hyphen, the Unicode hyphens and dashes U+2010 to U+2015, and the minus sign U+2212. */
const DASHES = new Set([
  '-',
  ...Array.from({ length: 6 }, (_, i) => String.fromCharCode(0x2010 + i)),
  String.fromCharCode(0x2212),
]);
const LOOK_ALIKES: Record<string, string> = { O: '0', I: '1', L: '1' };

function hash(normalised: string): string {
  return `rc1.${createHash('sha256').update(normalised).digest('hex')}`;
}

/** The 16 characters a typed code stands for, or null when it cannot be a recovery code. */
function normalise(input: unknown): string | null {
  if (typeof input !== 'string') {
    return null;
  }
  let out = '';
  for (const character of input.toUpperCase()) {
    if (/\s/.test(character) || DASHES.has(character)) {
      continue;
    }
    out += LOOK_ALIKES[character] ?? character;
    if (out.length > CODE_LENGTH) {
      return null;
    }
  }
  return CROCKFORD.test(out) ? out : null;
}

/**
 * New recovery codes: show `codes` to the user once (`XXXX-XXXX-XXXX-XXXX`, 80 random bits each) and store only
 * `hashes` (`rc1.` and the SHA-256 of the code). A fast hash is enough: 80 bits cannot be guessed from a dump.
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
    hashes.push(hash(normalised));
  }
  return { codes, hashes };
}

/**
 * The index of the stored hash a typed recovery code matches, or null. The input may be in any case, with spaces,
 * tabs, other whitespace and dashes anywhere, and `O`, `I`, `L` for `0`, `1`, `1`. Every valid stored hash is
 * compared in constant time, also after a match; damaged entries never match. Consuming the code (removing its hash
 * atomically) is up to the application.
 */
export function matchRecoveryCode(input: string, hashes: readonly string[]): number | null {
  const normalised = normalise(input);
  if (normalised === null) {
    return null;
  }
  const typed = Buffer.from(hash(normalised));
  let match: number | null = null;
  hashes.forEach((stored, index) => {
    if (typeof stored !== 'string' || !STORED.test(stored)) {
      return;
    }
    if (timingSafeEqual(Buffer.from(stored), typed) && match === null) {
      match = index;
    }
  });
  return match;
}
