import { describe, expect, it } from 'vitest';
import { checkUrl, parsePrivateHosts, SafeFetchError, safeFetch } from '../src/index.ts';
import { fakeResolver } from './helpers.ts';

const lan = parsePrivateHosts('box.test:3000, 10.0.0.0/8');
const inputs = [
  'not a url',
  'ftp://example.com/',
  'https://u:p@example.com/',
  'http://example.com/',
  'https://example.com:8443/',
  'https://10.0.0.5/',
  'https://169.254.169.254/',
  'https://box.test:4000/',
  'https://[fe80::1%25eth0]/',
  'https://example.com/',
];

/** What safeFetch says about the URL itself: the error of its url phase, or null when it got past the URL checks. */
async function fetchVerdict(input: string, privateHosts: ReturnType<typeof parsePrivateHosts>) {
  try {
    // The hook stops the request after the URL checks and before any connection, so no input reaches the network.
    await safeFetch(input, undefined, {
      privateHosts,
      dnsResolver: fakeResolver(['127.0.0.1']),
      beforeHop: () => {
        throw new Error('stop here');
      },
    });
  } catch (error) {
    if (error instanceof SafeFetchError && error.phase === 'url') return error;
    return null;
  }
  return null;
}

describe('checkUrl', () => {
  it('gives the same answer as safeFetch before any connection', async () => {
    for (const privateHosts of [null, lan]) {
      for (const input of inputs) {
        const expected = await fetchVerdict(input, privateHosts);
        const result = checkUrl(input, privateHosts);
        if (expected) {
          expect(result.ok, input).toBe(false);
          if (result.ok) continue;
          expect(result.error.code, input).toBe(expected.code);
          expect(result.error.reason, input).toBe(expected.reason);
          expect(result.error.host, input).toBe(expected.host);
          expect(result.error.hop).toBe(0);
          expect(result.error.phase).toBe('url');
        } else {
          expect(result, input).toEqual({ ok: true });
        }
      }
    }
  });

  it('never throws', () => {
    for (const input of [{} as unknown as string, '']) {
      const result = checkUrl(input, null);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error.code).toBe('invalid_url');
    }
  });

  it('accepts a bracketed IPv6 entry with a port', () => {
    const list = parsePrivateHosts('[::1]:8443');
    expect(checkUrl('https://[::1]:8443/', list).ok).toBe(true);
    const other = checkUrl('https://[::1]:8444/', list);
    expect(other.ok).toBe(false);
    if (!other.ok) expect(other.error.code).toBe('blocked_address');
  });
});
