import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { decodeTotpSecret, encodeBase32 } from './base32.ts';

/** Length of a time step in seconds (RFC 6238 default, what authenticator apps use). */
export const TOTP_PERIOD_SECONDS = 30;
/** Digits of a code. */
export const TOTP_DIGITS = 6;
/** Steps accepted before and after the current one, for clock drift and typing time. */
export const TOTP_WINDOW = 1;

const SECRET_BYTES = 20;
/** The largest time a `Date` can hold, in ms; beyond it a step no longer counts exactly. */
const MAX_TIME_MS = 8.64e15;
const CODE = /^[0-9]{6}$/;

/** The time step of `now` (a `Date` or milliseconds since the epoch; the current time by default). */
export function stepOf(now: Date | number | undefined = Date.now()): number {
  const ms = now instanceof Date ? now.getTime() : now;
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0 || ms > MAX_TIME_MS) {
    throw new TypeError('TOTP time: must be a valid date or a number of milliseconds from 0 to 8.64e15');
  }
  return Math.floor(ms / 1000 / TOTP_PERIOD_SECONDS);
}

/** HOTP (RFC 4226) with HMAC-SHA1: the code for one counter value. */
function codeAt(key: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', key).update(counter).digest();
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

/** A new random secret: 20 bytes (160 bits) as RFC 4648 base32, upper case, without padding. */
export function generateTotpSecret(): string {
  return encodeBase32(randomBytes(SECRET_BYTES));
}

/** The code of `secret` at `now`. For tests and smoke scripts; anyone with the secret can compute it. */
export function totpCode({ secret, now }: { secret: string; now?: Date | number | undefined }): string {
  return codeAt(decodeTotpSecret(secret), stepOf(now));
}

/**
 * Checks a code typed by a user against the previous, the current and the next step. Returns the matching step, or
 * null for a wrong code or one that is not exactly 6 ASCII digits. All three candidates are compared in constant
 * time. A bad secret or time throws a `TypeError`, whatever the code.
 */
export function verifyTotp({
  secret,
  code,
  now,
}: {
  secret: string;
  code: string;
  now?: Date | number | undefined;
}): { step: number } | null {
  const key = decodeTotpSecret(secret);
  const current = stepOf(now);
  if (typeof code !== 'string' || !CODE.test(code)) {
    return null;
  }
  const typed = Buffer.from(code);
  let match: number | null = null;
  for (let step = current - TOTP_WINDOW; step <= current + TOTP_WINDOW; step += 1) {
    const equal = step >= 0 && timingSafeEqual(Buffer.from(codeAt(key, step)), typed);
    if (equal && match === null) {
      match = step;
    }
  }
  return match === null ? null : { step: match };
}
