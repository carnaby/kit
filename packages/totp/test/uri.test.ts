import { describe, expect, it } from 'vitest';
import { totpUri } from '../src/index.ts';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('totpUri', () => {
  it('builds the key URI with an encoded issuer and account, and a normalised secret', () => {
    expect(
      totpUri({
        secret: 'gezdgnbvgy3tqojqgezdgnbvgy3tqojq',
        issuer: 'Example App',
        account: 'user+tag@example.com',
      }),
    ).toBe(
      'otpauth://totp/Example%20App:user%2Btag%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20App&algorithm=SHA1&digits=6&period=30',
    );
  });

  it('encodes non-ASCII characters the same way in the label and the issuer parameter', () => {
    const uri = totpUri({ secret: SECRET, issuer: 'Café', account: 'zoë smith@example.com' });
    expect(uri.startsWith('otpauth://totp/Caf%C3%A9:zo%C3%AB%20smith%40example.com?')).toBe(true);
    expect(uri).toContain('&issuer=Caf%C3%A9&');
  });

  it('refuses a colon in the issuer, empty fields, control characters, lone surrogates and a bad secret', () => {
    const newline = String.fromCharCode(10);
    const lone = String.fromCharCode(0xd800);
    const bad = [
      { secret: SECRET, issuer: 'A:B', account: 'a@example.com' },
      { secret: SECRET, issuer: '', account: 'a@example.com' },
      { secret: SECRET, issuer: 'Example', account: '' },
      { secret: SECRET, issuer: 'Example', account: `a${newline}b` },
      { secret: SECRET, issuer: `Ex${String.fromCharCode(0x7f)}`, account: 'a' },
      { secret: SECRET, issuer: 'Example', account: lone },
      { secret: 'GEZD-GNBV', issuer: 'Example', account: 'a' },
    ];
    for (const options of bad) {
      expect(() => totpUri(options), JSON.stringify(options.issuer)).toThrow(
        expect.objectContaining({
          name: 'TypeError',
          message: expect.stringMatching(/^TOTP (URI|secret): /),
        }),
      );
    }
  });
});
