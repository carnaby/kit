import { describe, expect, it } from 'vitest';
import { type ClientKeyOptions, createClientKey, createLimiter } from '../src/index.ts';

const TRUSTED: ClientKeyOptions = { proxy: { trusted: ['10.0.0.0/8'] } };
const PROXY = '10.0.0.2';

function forwarded(
  options: ClientKeyOptions,
  remoteAddress: string | undefined,
  xff?: string | string[],
): string {
  return createClientKey(options)({
    remoteAddress,
    headers: xff === undefined ? {} : { 'x-forwarded-for': xff },
  });
}

describe("proxy: 'none'", () => {
  it('ignores forwarded headers', () => {
    expect(forwarded({ proxy: 'none' }, '192.0.2.1', '198.51.100.9')).toBe('192.0.2.1');
  });

  it('gives one IPv6 network one key', () => {
    expect(forwarded({ proxy: 'none' }, '2001:db8:1:2::1')).toBe('2001:db8:1:2::/64');
    expect(forwarded({ proxy: 'none' }, '2001:db8:1:2:ffff::9')).toBe('2001:db8:1:2::/64');
  });

  it('can only widen the network', () => {
    expect(forwarded({ proxy: 'none', ipv6Prefix: 56 }, '2001:db8:1:2ff::1')).toBe('2001:db8:1:200::/56');
  });

  it('shares one key when there is no usable address', () => {
    expect(forwarded({ proxy: 'none' }, undefined, '198.51.100.9')).toBe('unknown');
    expect(forwarded({ proxy: 'none' }, '/run/app.sock')).toBe('unknown');
  });
});

describe('proxy: { trusted }', () => {
  it('ignores the header from an untrusted socket', () => {
    expect(forwarded(TRUSTED, '192.0.2.1', '198.51.100.9')).toBe('192.0.2.1');
    expect(forwarded(TRUSTED, undefined, '198.51.100.9')).toBe('unknown');
  });

  it('takes the right-most untrusted entry', () => {
    expect(forwarded(TRUSTED, PROXY, '203.0.113.5, 198.51.100.9, 10.0.0.3')).toBe('198.51.100.9');
    expect(forwarded(TRUSTED, `::ffff:${PROXY}`, '203.0.113.5,198.51.100.9')).toBe('198.51.100.9');
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['all trusted', '10.0.0.9'],
    ['all trusted, chosen by the client', '10.9.9.9, 10.0.0.9'],
    ['nonsense', 'x'],
    ['an empty last entry', '198.51.100.9,'],
    ['nonsense last', '198.51.100.9, x'],
    ['nonsense behind a trusted entry', '198.51.100.9, x, 10.0.0.3'],
    ['a zone with a bracket', 'fe80::1%eth0]'],
  ])('falls back to the socket: %s', (_name, xff) => {
    expect(forwarded(TRUSTED, PROXY, xff)).toBe(PROXY);
  });

  it('gives an address one key whatever its zone', () => {
    for (const xff of ['fe80::1', 'fe80::1%eth0', 'fe80::1%eth1', '[fe80::1%eth0]:443']) {
      expect(forwarded(TRUSTED, PROXY, xff)).toBe('fe80::/64');
    }
  });

  it('accepts entries with a port', () => {
    expect(forwarded(TRUSTED, PROXY, '198.51.100.9:5678')).toBe('198.51.100.9');
    expect(forwarded(TRUSTED, PROXY, '[2001:db8:1:2::9]:443')).toBe('2001:db8:1:2::/64');
    expect(forwarded(TRUSTED, PROXY, '[2001:db8:1:2::9]')).toBe('2001:db8:1:2::/64');
    expect(forwarded(TRUSTED, PROXY, '198.51.100.9:99999999')).toBe(PROXY);
  });

  it('joins a repeated header in order', () => {
    expect(forwarded(TRUSTED, PROXY, ['203.0.113.5', '198.51.100.9'])).toBe('198.51.100.9');
  });

  it('reads Fetch headers like Node headers', () => {
    const headers = new Headers({ 'X-Forwarded-For': '203.0.113.5, 198.51.100.9' });
    expect(createClientKey(TRUSTED)({ remoteAddress: PROXY, headers })).toBe('198.51.100.9');
  });

  it('is not confused by a header named get', () => {
    const headers = { get: 'x', 'x-forwarded-for': '198.51.100.9' };
    expect(createClientKey(TRUSTED)({ remoteAddress: PROXY, headers })).toBe('198.51.100.9');
  });
});

describe('proxy: { trusted, clientIpHeader }', () => {
  const options: ClientKeyOptions = {
    proxy: { trusted: ['10.0.0.0/8'], clientIpHeader: 'CF-Connecting-IP' },
  };
  const read = (remoteAddress: string, value?: string | string[]) =>
    createClientKey(options)({
      remoteAddress,
      headers: {
        'x-forwarded-for': '203.0.113.5',
        ...(value === undefined ? {} : { 'cf-connecting-ip': value }),
      },
    });

  it('reads the header from a trusted socket only', () => {
    expect(read(PROXY, '198.51.100.9')).toBe('198.51.100.9');
    expect(read(PROXY, '2001:db8:1:2::9')).toBe('2001:db8:1:2::/64');
    expect(read('192.0.2.1', '198.51.100.9')).toBe('192.0.2.1');
  });

  it('needs exactly one address in it', () => {
    for (const value of [undefined, '', 'x', '198.51.100.9, 203.0.113.5', ['198.51.100.9', '203.0.113.5']]) {
      expect(read(PROXY, value)).toBe(PROXY);
    }
  });
});

describe('proxy: { hops }', () => {
  it('counts entries from the right', () => {
    expect(forwarded({ proxy: { hops: 1 } }, undefined, '203.0.113.5, 198.51.100.9')).toBe('198.51.100.9');
    expect(forwarded({ proxy: { hops: 2 } }, undefined, '203.0.113.5, 198.51.100.9')).toBe('203.0.113.5');
  });

  it('shares one key when the entry is missing or nonsense', () => {
    expect(forwarded({ proxy: { hops: 3 } }, '192.0.2.1', '203.0.113.5, 198.51.100.9')).toBe('unknown');
    expect(forwarded({ proxy: { hops: 1 } }, '192.0.2.1')).toBe('unknown');
    expect(forwarded({ proxy: { hops: 1 } }, undefined, '198.51.100.9, x')).toBe('unknown');
  });
});

it('reads only headers that are there, whatever the name', () => {
  for (const clientIpHeader of ['constructor', 'x-real-ip']) {
    const clientKey = createClientKey({ proxy: { trusted: [PROXY], clientIpHeader } });
    expect(clientKey({ remoteAddress: PROXY, headers: {} })).toBe(PROXY);
    const own = { [clientIpHeader]: 7 } as unknown as Record<string, string>;
    expect(clientKey({ remoteAddress: PROXY, headers: own })).toBe(PROXY);
  }
});

it('does not read a header that the object only inherits', () => {
  const clientKey = createClientKey({ proxy: { trusted: [PROXY], clientIpHeader: 'x-real-ip' } });
  const headers = Object.create({ 'x-real-ip': '198.51.100.9' }) as Record<string, string>;
  expect(clientKey({ remoteAddress: PROXY, headers })).toBe(PROXY);
});

it('takes lists that cannot be changed', () => {
  const settings = { proxy: { trusted: [PROXY] } } as const;
  expect(forwarded(settings, PROXY, '198.51.100.9')).toBe('198.51.100.9');
  const windows = [{ max: 1, seconds: 10 }] as const;
  expect(createLimiter({ windows }).hit('k').allowed).toBe(true);
});

it('never throws for what a request contains', () => {
  let seed = 7;
  const random = (n: number) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % n;
  };
  const parts = [
    '198.51.100.9',
    '10.0.0.3',
    '2001:db8::1',
    ',',
    ', ',
    ':',
    '[',
    ']',
    '%',
    ':80',
    'x',
    ' ',
    '::',
    '.',
    '\t',
  ];
  const keys = [
    TRUSTED,
    { proxy: { hops: 2 } },
    { proxy: { trusted: ['10.0.0.2'], clientIpHeader: 'x-real-ip' } },
  ].map((options) => createClientKey(options as ClientKeyOptions));
  for (let i = 0; i < 200; i += 1) {
    const value = Array.from({ length: random(8) }, () => parts[random(parts.length)]).join('');
    for (const clientKey of keys) {
      const key = clientKey({
        remoteAddress: PROXY,
        headers: { 'x-forwarded-for': value, 'x-real-ip': value },
      });
      expect(key).toMatch(/^(unknown|[0-9.]+|[0-9a-f:]+::\/64|::\/64)$/);
    }
  }
});

describe('options', () => {
  it.each([
    undefined,
    {},
    { proxy: undefined },
    { proxy: 'cloudflare' },
    { proxy: {} },
    { proxy: null },
    { proxy: { trusted: ['10.0.0.2'], hops: 1 } },
    { proxy: { clientIpHeader: 'x-real-ip' } },
    { proxy: { hops: 1, clientIpHeader: 'x-real-ip' } },
    { proxy: { hops: 0 } },
    { proxy: { hops: 11 } },
    { proxy: { hops: 1.5 } },
    { proxy: { hops: '1' } },
    { proxy: { trusted: [] } },
    { proxy: { trusted: ['10.0.0.2'], clientIpHeader: '' } },
    { proxy: { trusted: ['10.0.0.2'], clientIpHeader: 'X-Forwarded-For' } },
    { proxy: { trusted: ['10.0.0.2'], clientIpHeader: 'a b' } },
    { proxy: 'none', ipv6Prefix: 47 },
    { proxy: 'none', ipv6Prefix: 65 },
    { proxy: 'none', ipv6Prefix: 60.5 },
    { proxy: 'none', ipv6Prefix: null },
  ])('refuses %j', (options) => {
    expect(() => createClientKey(options as ClientKeyOptions)).toThrow(
      expect.objectContaining({ name: 'TypeError', message: expect.stringMatching(/^Client key: /) }),
    );
  });
});
