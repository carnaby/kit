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

/** Thrown by the hook: the request got past every URL check, and stops here before any connection. */
class ReachedHook extends Error {}

type Verdict = { reached: true } | { reached: false; error: SafeFetchError };

/**
 * What safeFetch says about the URL itself: refused by a url-phase error, or past the URL checks (the hook ran).
 * Anything else is not a verdict and fails the test.
 */
async function fetchVerdict(
  input: string,
  privateHosts: ReturnType<typeof parsePrivateHosts>,
): Promise<Verdict> {
  try {
    // The hook stops the request after the URL checks and before any connection, so no input reaches the network.
    await safeFetch(input, undefined, {
      privateHosts,
      dnsResolver: fakeResolver(['127.0.0.1']),
      beforeHop: () => {
        throw new ReachedHook();
      },
    });
  } catch (error) {
    if (error instanceof ReachedHook) return { reached: true };
    if (error instanceof SafeFetchError && error.phase === 'url') return { reached: false, error };
    throw new Error(`${input}: neither refused by the URL checks nor reached the hook`);
  }
  throw new Error(`${input}: the request completed`);
}

describe('checkUrl', () => {
  it('gives the same answer as safeFetch before any connection', async () => {
    for (const privateHosts of [null, lan]) {
      for (const input of inputs) {
        const row = `${privateHosts ? 'with list' : 'public'} ${input}`;
        const verdict = await fetchVerdict(input, privateHosts);
        const result = checkUrl(input, privateHosts);
        if (result.ok) {
          expect(verdict, row).toEqual({ reached: true });
          continue;
        }
        expect(verdict.reached, row).toBe(false);
        if (verdict.reached) continue;
        expect(result.error.code, row).toBe(verdict.error.code);
        expect(result.error.reason, row).toBe(verdict.error.reason);
        expect(result.error.host, row).toBe(verdict.error.host);
        expect(result.error.hop, row).toBe(0);
        expect(result.error.phase, row).toBe('url');
      }
    }
  });

  it('never throws', () => {
    const odd: unknown[] = [{}, '', new Request('https://example.com/'), Object.create(null)];
    for (const input of odd) {
      const result = checkUrl(input as string, null);
      expect(result.ok, String(typeof input)).toBe(false);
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
