import { describe, expect, it } from 'vitest';
import { redactEcho, redactEchoJson } from '../src/index.ts';
import { echoRedactor, redactHeaders } from '../src/redact.ts';

const R = '[REDACTED]';
/** A value with characters that encoders treat differently: "/", "+", "=", a space and "~". */
const VALUE = 'Ab/c+D=e f~g_12345';

const pythonQuote = (s: string) =>
  // urllib.parse.quote: "/" stays raw, everything else outside unreserved is %XX.
  [...Buffer.from(s, 'utf8')]
    .map((b) => {
      const c = String.fromCharCode(b);
      return /[A-Za-z0-9_.~/-]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    })
    .join('');

describe('echo redaction', () => {
  it('catches the value in every spelling and keeps the rest', () => {
    const value = 'a+b/c=d%e-token';
    const forms = [
      value,
      value.toUpperCase(),
      encodeURIComponent(value),
      encodeURIComponent(encodeURIComponent(value)),
      new URLSearchParams({ v: value }).toString().slice(2),
      JSON.stringify(value).slice(1, -1).replace('/', '\\/'),
      Buffer.from(`u:${value}`).toString('base64'),
      Buffer.from(`xy${value}`).toString('base64url'),
    ];
    for (const form of forms) {
      const out = redactEcho(`before ${form} after`, [value]);
      expect(out, form).not.toContain(form);
      expect(out, form).toContain(R);
    }
    expect(redactEcho(`id=${value}&ok=1`, [value])).toBe(`id=${R}&ok=1`);
    expect(redactEcho('nothing here', [value])).toBe('nothing here');
    expect(redactEcho('anything', [''])).toBe('anything');
    expect(
      redactEchoJson({ n: 12345678, [value]: [encodeURIComponent(value)], keep: 1 }, ['0012345678', value]),
    ).toEqual({
      n: R,
      [R]: [R],
      keep: 1,
    });
  });

  it('redacts a value with a quote and a backslash in its JSON-escaped form', () => {
    const value = 'ab"cd\\ef-token-123';
    expect(redactEcho('{"x":"ab\\"cd\\\\ef-token-123"}', [value])).toBe(`{"x":"${R}"}`);
    expect(redactEcho('note: ab\\"CD\\\\ef-token-123 and \\u0061b\\"cd\\\\ef-token-123', [value])).toBe(R);
    expect(redactEcho('a \\\\"literal\\" b', [value])).toBe('a \\\\"literal\\" b');
  });

  it('catches the spellings an API may echo a value in', () => {
    const echoes: Record<string, string> = {
      raw: `token=${VALUE}`,
      upperHex: `q=${encodeURIComponent(VALUE)}`,
      lowerHex: `q=${encodeURIComponent(VALUE).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())}`,
      form: new URLSearchParams({ q: VALUE }).toString(),
      pythonQuote: `/echo?q=${pythonQuote(VALUE)}`,
      doubleEncoded: `next=${encodeURIComponent(`https://x.example/?q=${encodeURIComponent(VALUE)}`)}`,
      upperCase: `TOKEN=${VALUE.toUpperCase()}`,
      lowerCase: `token=${VALUE.toLowerCase()}`,
      base64: Buffer.from(VALUE).toString('base64'),
      base64url: Buffer.from(VALUE).toString('base64url'),
      basicAuth: `Basic ${Buffer.from(`user:${VALUE}`).toString('base64')}`,
      basicAuth2: `Basic ${Buffer.from(`us:${VALUE}`).toString('base64')}`,
      basicAuth3: `Basic ${Buffer.from(`u:${VALUE}`).toString('base64url')}`,
      jsonInString: JSON.stringify({ token: VALUE }).replace(/\//g, '\\/'),
      unicodeEscaped: `{"token":"${[...VALUE].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')}"}`,
    };
    for (const [name, echo] of Object.entries(echoes)) {
      const out = redactEchoJson({ [echo]: echo }, [VALUE]) as Record<string, string>;
      const [key, value] = Object.entries(out)[0] as [string, string];
      for (const shown of [key, value]) {
        expect(shown, name).toContain(R);
        expect(shown.toLowerCase(), name).not.toContain(VALUE.toLowerCase());
        expect(shown, name).not.toContain(Buffer.from(VALUE).toString('base64').slice(0, 12));
      }
    }
  });

  it('catches numeric values, with or without leading zeros', () => {
    const out = redactEchoJson({ a: 12345678901234, b: '0012345678901234' }, ['0012345678901234']);
    expect(out).toEqual({ a: R, b: R });
    // A digits-only value whose significant part is short does not turn ordinary numbers into a redaction.
    expect(redactEchoJson({ n: 42 }, ['00000000000042'])).toEqual({ n: 42 });
  });

  it('keeps readable text around plain matches and leaves other data alone', () => {
    expect(redactEchoJson({ auth: `Bearer ${VALUE}` }, [VALUE])).toEqual({ auth: `Bearer ${R}` });
    expect(redactEchoJson({ auth: `Bearer ${VALUE.toUpperCase()}` }, [VALUE])).toEqual({
      auth: `Bearer ${R}`,
    });
    const data = {
      city: 'Bratislava',
      note: 'Ľudovít Štúr, 100% sure + more / less',
      when: '2026-10-26T12:00:00Z',
      n: 3.14,
      ok: true,
      none: null,
      list: ['a+b', 'c%2Fd', 'QWJjZGVm'],
    };
    expect(redactEchoJson(data, [VALUE])).toEqual(data);
  });

  it('redacts messages the same way', () => {
    expect(redactEcho(`failed for ${encodeURIComponent(VALUE).toLowerCase()}`, [VALUE])).not.toMatch(
      /ab%2fc/i,
    );
    expect(redactEcho(`plain ${VALUE} text`, [VALUE])).toBe(`plain ${R} text`);
  });

  it('treats percent-escapes that are invalid UTF-8 as U+FFFD instead of throwing', () => {
    expect(redactEcho('x=%ff%fe and %E0%A4 tail', ['secret-value-1'])).toBe('x=%ff%fe and %E0%A4 tail');
    expect(redactEcho('x=%ff secret%2Dvalue-1', ['secret-value-1'])).toBe(R);
  });

  it('redacts response headers, drops the listed ones and keeps each Set-Cookie separate', () => {
    const headers = new Headers({ 'x-echo': `token=${VALUE}`, 'content-type': 'text/plain' });
    headers.append('set-cookie', 'a=1');
    headers.append('set-cookie', `b=${encodeURIComponent(VALUE)}`);
    const out = redactHeaders(headers, echoRedactor([VALUE]), new Set(['content-type']));
    expect(out.get('x-echo')).toBe(`token=${R}`);
    expect(out.has('content-type')).toBe(false);
    expect(out.getSetCookie()).toEqual(['a=1', `b=${R}`]);
    expect(redactHeaders(headers, echoRedactor([])).get('x-echo')).toBe(`token=${VALUE}`);
    expect(redactHeaders(headers, echoRedactor([''])).get('content-type')).toBe('text/plain');
  });
});
