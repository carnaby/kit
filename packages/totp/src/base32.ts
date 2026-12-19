const RFC4648 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
/** A secret shorter than this is refused: RFC 4226 requires at least 128 bits. */
const MIN_SECRET_BYTES = 16;
/** Base32 letters in either case, then at most 6 padding characters. */
const SECRET_SHAPE = /^[A-Za-z2-7]+={0,6}$/;

function encode(bytes: Uint8Array, alphabet: string): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += alphabet[(buffer << (5 - bits)) & 31];
  }
  return out;
}

/** RFC 4648 base32, upper case, without padding. */
export function encodeBase32(bytes: Uint8Array): string {
  return encode(bytes, RFC4648);
}

/** Crockford base32 (`0-9A-Z` without `I L O U`), without padding. */
export function encodeCrockford(bytes: Uint8Array): string {
  return encode(bytes, CROCKFORD);
}

/**
 * The bytes of a TOTP secret in RFC 4648 base32: ASCII letters in any case and the digits 2-7, then at most 6 `=`
 * that fill the last block of 8 characters. Any other character, other padding, a length no base32 text can have, or
 * fewer than 16 bytes is a `TypeError` that never quotes the secret.
 */
export function decodeTotpSecret(secret: string): Buffer {
  if (typeof secret !== 'string') {
    throw new TypeError('TOTP secret: must be a base32 string');
  }
  // ASCII only, before upper-casing: Unicode case rules would turn some letters into base32 (for example a ligature).
  if (!SECRET_SHAPE.test(secret)) {
    throw new TypeError('TOTP secret: contains a character outside base32 (A-Z, 2-7) or misplaced padding');
  }
  const padding = secret.indexOf('=');
  if (padding >= 0 && secret.length % 8 !== 0) {
    throw new TypeError('TOTP secret: padding must fill the last block of 8 characters');
  }
  const text = (padding >= 0 ? secret.slice(0, padding) : secret).toUpperCase();
  if (text.length % 8 === 1 || text.length % 8 === 3 || text.length % 8 === 6) {
    throw new TypeError('TOTP secret: not a valid base32 length');
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of text) {
    const value = RFC4648.indexOf(character);
    if (value < 0) {
      throw new TypeError('TOTP secret: contains a character outside base32 (A-Z, 2-7)');
    }
    buffer = ((buffer << 5) | value) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bytes.length < MIN_SECRET_BYTES) {
    throw new TypeError(`TOTP secret: must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  return Buffer.from(bytes);
}

/**
 * True when `secret` is a TOTP secret that `totpCode`, `verifyTotp`, `verifyTotpOnce` and `totpUri` accept, by exactly
 * their rules; false for anything else, never a throw. A plain `boolean`, not a type guard: a string can be false.
 */
export function isValidTotpSecret(secret: unknown): boolean {
  try {
    decodeTotpSecret(secret as string);
    return true;
  } catch {
    return false;
  }
}
