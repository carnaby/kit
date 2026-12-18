import { describe, expect, it } from 'vitest';
import { decodeTotpSecret, encodeBase32, encodeCrockford } from '../src/base32.ts';

const NOT_QUOTED = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^TOTP secret: /),
});

describe('base32', () => {
  it('encodes the RFC 4648 vectors without padding', () => {
    const cases = [
      ['', ''],
      ['f', 'MY'],
      ['fo', 'MZXQ'],
      ['foo', 'MZXW6'],
      ['foob', 'MZXW6YQ'],
      ['fooba', 'MZXW6YTB'],
      ['foobar', 'MZXW6YTBOI'],
    ] as const;
    for (const [text, encoded] of cases) {
      expect(encodeBase32(Buffer.from(text))).toBe(encoded);
    }
  });

  it('decodes a secret in any case, with or without padding', () => {
    const key = Buffer.from('12345678901234567890');
    for (const secret of ['GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'gezdgnbvgy3tqojqgezdgnbvgy3tqojq']) {
      expect(decodeTotpSecret(secret).equals(key)).toBe(true);
    }
    const sixteen = Buffer.from('0123456789abcdef'); // 16 bytes = 26 characters + 6 padding
    expect(decodeTotpSecret(`${encodeBase32(sixteen)}======`).equals(sixteen)).toBe(true);
  });

  it('refuses other characters, impossible lengths and short secrets, without quoting them', () => {
    const bad: unknown[] = [
      'GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ',
      'GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ',
      'GEZDGNBVGY3TQOJ0GEZDGNBVGY3TQOJQ',
      'GEZDGNBVGY3TQOJ1GEZDGNBVGY3TQOJQ',
      'GEZDGNBVGY3TQOJ8GEZDGNBVGY3TQOJQ',
      'GEZDGNBVGY3TQOJQ=GEZDGNBVGY3TQOJQ',
      'A'.repeat(25),
      'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQA', // 33 % 8 = 1: no base32 text has this length, though 20 bytes would decode
      'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQAAA', // 35 % 8 = 3
      'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQAAAAAA', // 38 % 8 = 6
      'MZXW6YTBMZXW6YTBMZXW6YT',
      '',
      42,
      null,
    ];
    for (const secret of bad) {
      let error: unknown;
      try {
        decodeTotpSecret(secret as string);
      } catch (caught) {
        error = caught;
      }
      expect(error, String(secret)).toEqual(NOT_QUOTED);
      expect(String(error)).not.toMatch(/GEZD|MZXW|AAAA/);
    }
  });

  it('encodes Crockford base32', () => {
    expect(encodeCrockford(Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff]))).toBe('ZZZZZZZZ');
    expect(encodeCrockford(Buffer.alloc(5))).toBe('00000000');
    expect(encodeCrockford(Buffer.from([0x08, 0x42, 0x10, 0x84, 0x21]))).toBe('11111111');
  });
});
