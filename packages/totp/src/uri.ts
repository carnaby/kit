import { decodeTotpSecret, encodeBase32 } from './base32.ts';
import { TOTP_DIGITS, TOTP_PERIOD_SECONDS } from './totp.ts';

function checkLabelPart(name: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`TOTP URI: ${name} must be a non-empty string`);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new TypeError(`TOTP URI: ${name} contains a control character`);
    }
  }
  if (!value.isWellFormed()) {
    throw new TypeError(`TOTP URI: ${name} is not well-formed Unicode`);
  }
}

/**
 * The `otpauth://totp/` key URI for a QR code: `issuer:account` as the label, the secret in upper case without
 * padding, and the issuer, algorithm, digits and period as parameters. The issuer must not contain `:`, which
 * separates it from the account in the label.
 */
export function totpUri({
  secret,
  issuer,
  account,
}: {
  secret: string;
  issuer: string;
  account: string;
}): string {
  checkLabelPart('issuer', issuer);
  checkLabelPart('account', account);
  if (issuer.includes(':')) {
    throw new TypeError('TOTP URI: issuer must not contain a colon');
  }
  const normalised = encodeBase32(decodeTotpSecret(secret));
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const query = [
    `secret=${normalised}`,
    `issuer=${encodeURIComponent(issuer)}`,
    'algorithm=SHA1',
    `digits=${TOTP_DIGITS}`,
    `period=${TOTP_PERIOD_SECONDS}`,
  ].join('&');
  return `otpauth://totp/${label}?${query}`;
}
