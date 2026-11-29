import { isIP } from 'node:net';
import { describe, expect, it } from 'vitest';
import { guardedLookup } from '../src/dispatcher.ts';
import { SafeFetchError } from '../src/errors.ts';
import { checkHop, type HopMode, redirectTarget } from '../src/hop.ts';
import { type PrivateHosts, parsePrivateHosts } from '../src/index.ts';
import type { DnsResolver } from '../src/types.ts';

const parse = (raw: string) => parsePrivateHosts(raw)!;
const hosts = parse('homeassistant.lan, 192.168.1.0/24');

const fakeResolver =
  (ips: string[]): DnsResolver =>
  (_host, _options, callback) =>
    callback(
      null,
      ips.map((address) => ({ address, family: isIP(address) })),
    );

/** Runs the guarded lookup against a fake DNS answer; resolves to "ok" or the error code. */
function lookup(mode: HopMode, privateHosts: PrivateHosts | null, host: string, ...ips: string[]) {
  return new Promise<string>((done) =>
    guardedLookup(mode, privateHosts, fakeResolver(ips))(host, { all: true }, (err) =>
      done(err ? ((err as NodeJS.ErrnoException).code ?? 'error') : 'ok'),
    ),
  );
}

/** Runs the guarded lookup the way a socket does (one address), and returns what it answered. */
function lookupOnce(mode: HopMode, privateHosts: PrivateHosts | null, host: string, resolve: DnsResolver) {
  return new Promise<{ error?: string | undefined; address?: string; family?: number | undefined }>((done) =>
    guardedLookup(mode, privateHosts, resolve)(host, {}, (err, address, family) =>
      done(
        err
          ? { error: (err as NodeJS.ErrnoException).code }
          : { address: address as string, family: family as number | undefined },
      ),
    ),
  );
}

/** The SafeFetchError a call throws; fails the test when it throws nothing or something else. */
function thrown(f: () => unknown): SafeFetchError {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(SafeFetchError);
    return e as SafeFetchError;
  }
  throw new Error('did not throw');
}

const refusal = (code: string, extra: Record<string, unknown> = {}) =>
  expect.objectContaining({ code, ...extra });

describe('the guarded lookup', () => {
  it('marks a refused answer of only public addresses', async () => {
    const boxes = parse('box.test:3000');
    const refused = (...ips: string[]) =>
      new Promise<unknown>((done) =>
        guardedLookup('lan', boxes, fakeResolver(ips))('other.test', { all: true }, (err) => done(err)),
      );
    expect(await refused('93.184.216.34')).toMatchObject({ code: 'EBLOCKED', onlyPublic: true });
    expect(await refused('10.0.0.5')).toMatchObject({ code: 'EBLOCKED', onlyPublic: false });
    expect(await refused('93.184.216.34', '10.0.0.5')).toMatchObject({ code: 'EBLOCKED', onlyPublic: false });
    expect(await refused()).toMatchObject({ code: 'EBLOCKED', onlyPublic: false });
  });

  it('computes onlyPublic over the refused addresses, not the whole answer', async () => {
    const boxes = parse('box.test:3000');
    const error = await new Promise<unknown>((done) =>
      guardedLookup('lan', boxes, fakeResolver(['93.184.216.34', '10.0.0.5']))(
        'box.test',
        { all: true },
        done,
      ),
    );
    // Only the public address is refused; the listed LAN address is allowed, so the refusal is about the mode.
    expect(error).toMatchObject({ code: 'EBLOCKED', onlyPublic: true });
  });

  it('keeps the public rules without a list, and on public hops', async () => {
    expect(await lookup('public', null, 'api.example.com', '93.184.216.34')).toBe('ok');
    expect(await lookup('public', null, 'api.example.com', '192.168.1.5')).toBe('EBLOCKED');
    expect(await lookup('public', hosts, 'homeassistant.lan', '192.168.1.5')).toBe('EBLOCKED');
  });

  it('checks every resolved address inside the socket lookup (no DNS rebinding window)', async () => {
    expect(await lookupOnce('public', null, 'x.example', fakeResolver(['93.184.216.34']))).toEqual({
      address: '93.184.216.34',
      family: 4,
    });
    expect(await lookup('public', null, 'x.example', '10.1.2.3')).toBe('EBLOCKED');
    expect(await lookup('public', null, 'x.example', '93.184.216.34', '127.0.0.1')).toBe('EBLOCKED');
    expect(await lookup('public', null, 'x.example', '::ffff:127.0.0.1')).toBe('EBLOCKED');
    expect(await lookup('public', null, 'x.example')).toBe('EBLOCKED');
    expect(await lookup('lan', parse('lan.example'), 'lan.example', '10.1.2.3')).toBe('ok');
  });

  it('asks the resolver for every address and answers a socket with the first one', async () => {
    const asked: unknown[] = [];
    const resolve: DnsResolver = (host, options, callback) => {
      asked.push([host, options.all]);
      callback(null, [
        { address: 'fd00::5', family: 6 },
        { address: '10.1.2.3', family: 4 },
      ]);
    };
    expect(await lookupOnce('lan', parse('lan.example'), 'lan.example', resolve)).toEqual({
      address: 'fd00::5',
      family: 6,
    });
    expect(asked).toEqual([['lan.example', true]]);
    const all = await new Promise<unknown>((done) =>
      guardedLookup('lan', parse('lan.example'), resolve)('lan.example', { all: true }, (_err, addresses) =>
        done(addresses),
      ),
    );
    expect(all).toEqual([
      { address: 'fd00::5', family: 6 },
      { address: '10.1.2.3', family: 4 },
    ]);
  });

  it('passes a resolver error through unchanged', async () => {
    const resolve: DnsResolver = (_host, _options, callback) =>
      callback(Object.assign(new Error('not found'), { code: 'ENOTFOUND' }), []);
    expect(await lookupOnce('public', null, 'x.example', resolve)).toEqual({ error: 'ENOTFOUND' });
  });

  it('lets a listed name resolve only into ordinary LAN ranges (DNS rebinding)', async () => {
    expect(await lookup('lan', hosts, 'homeassistant.lan', '10.0.0.7')).toBe('ok');
    expect(await lookup('lan', hosts, 'HomeAssistant.LAN.', 'fd12::7')).toBe('ok');
    for (const ip of [
      '127.0.0.1',
      '::1',
      '169.254.169.254',
      '169.254.1.1',
      'fe80::1',
      '0.0.0.0',
      'fd00:ec2::254',
      '64:ff9b::7f00:1',
      '8.8.8.8',
      '::ffff:127.0.0.1',
    ]) {
      expect([ip, await lookup('lan', hosts, 'homeassistant.lan', ip)]).toEqual([ip, 'EBLOCKED']);
    }
  });

  it('lets any name reach an address a range covers, in any spelling', async () => {
    expect(await lookup('lan', hosts, 'proxmox.home.arpa', '192.168.1.10')).toBe('ok');
    expect(await lookup('lan', hosts, 'proxmox.home.arpa', '::ffff:192.168.1.10')).toBe('ok');
    expect(await lookup('lan', hosts, 'proxmox.home.arpa', '10.0.0.1')).toBe('EBLOCKED');
  });

  it('blocks a whole answer when one address is not allowed', async () => {
    expect(await lookup('lan', hosts, 'homeassistant.lan', '10.0.0.7', '127.0.0.1')).toBe('EBLOCKED');
    expect(await lookup('mixed', hosts, 'api.example.com', '93.184.216.34', '10.0.0.7')).toBe('EBLOCKED');
  });

  it('never sends plain http or another port to a public address, but lets https on 443 reach both', async () => {
    expect(await lookup('lan', hosts, 'unlisted.example', '93.184.216.34')).toBe('EBLOCKED');
    expect(await lookup('mixed', hosts, 'unlisted.example', '93.184.216.34')).toBe('ok');
    expect(await lookup('mixed', hosts, 'nas.example', '192.168.1.20')).toBe('ok');
  });

  it('never lets a listed name resolve to a link-local or metadata address', async () => {
    const lanName = parse('lan.example');
    for (const ip of [
      '169.254.169.254',
      '169.254.1.1',
      '::ffff:169.254.169.254',
      'fe80::1',
      'fd00:ec2::254',
      '100.100.100.200',
    ]) {
      expect([ip, await lookup('lan', lanName, 'lan.example', ip)]).toEqual([ip, 'EBLOCKED']);
    }
    expect(await lookup('lan', lanName, 'lan.example', '10.1.2.3', '169.254.169.254')).toBe('EBLOCKED');
    expect(await lookup('lan', lanName, 'lan.example', '10.1.2.3', 'fd00::5')).toBe('ok');
  });

  it('never lets a name reach a metadata or link-local address, even one an address entry opens', async () => {
    const opened = parse('lan.example, 169.254.169.254, fd00:ec2::254, 169.254.0.0/16');
    for (const mode of ['lan', 'mixed'] as const) {
      for (const [host, ip] of [
        ['lan.example', '169.254.169.254'],
        ['other.example', '169.254.169.254'],
        ['other.example', '::ffff:169.254.169.254'],
        ['other.example', 'fd00:ec2::254'],
        ['other.example', '169.254.1.1'],
      ] as const) {
        expect([mode, host, ip, await lookup(mode, opened, host, ip)]).toEqual([mode, host, ip, 'EBLOCKED']);
      }
    }
    // A literal entry is the owner's explicit choice; for a literal host no DNS answer is involved.
    expect(await lookup('lan', opened, '169.254.169.254', '169.254.169.254')).toBe('ok');
  });
});

describe('URL checks', () => {
  it('gives every invalid_url and redirect_rejected refusal its reason', () => {
    const first = checkHop('https://example.com/', null, 0);
    for (const [run, extra] of [
      [() => checkHop('not a url', null, 0), { code: 'invalid_url', reason: 'malformed' }],
      [() => checkHop('ftp://example.com/', null, 0), { code: 'invalid_url', reason: 'scheme' }],
      [() => checkHop('https://u:p@example.com/', null, 0), { code: 'invalid_url', reason: 'credentials' }],
      [
        () => redirectTarget(first, 'http://[', null),
        { code: 'redirect_rejected', reason: 'bad_location', hop: 1 },
      ],
      [
        () => redirectTarget(first, 'http://example.com/', parse('example.com')),
        { code: 'redirect_rejected', reason: 'downgrade', hop: 1 },
      ],
    ] as const) {
      expect(run).toThrow(refusal(extra.code, { ...extra, phase: 'url' }));
    }
  });

  it('answers like a public instance without a list', () => {
    expect(() => checkHop('http://example.com/data.json', null, 0)).toThrow(
      refusal('plain_http_not_allowed', { host: 'example.com' }),
    );
    expect(() => checkHop('https://example.com:8443/x', null, 0)).toThrow(
      refusal('port_not_allowed', { host: 'example.com' }),
    );
    expect(() => checkHop('https://192.168.1.10/x', null, 0)).toThrow(
      refusal('blocked_address', { host: '192.168.1.10' }),
    );
    expect(() => checkHop('https://3232235786/x', null, 0)).toThrow(
      refusal('blocked_address', { host: '192.168.1.10' }),
    );
    expect(() => checkHop('https://127.0.0.1/', null, 0)).toThrow(refusal('blocked_address'));
    expect(() => checkHop('https://[::ffff:7f00:1]/', null, 0)).toThrow(
      refusal('blocked_address', { host: '::ffff:7f00:1' }),
    );
    expect(() => checkHop('http://media-app:3000/', null, 0)).toThrow(refusal('plain_http_not_allowed'));
    expect(checkHop('https://example.com/x', null, 0).mode).toBe('public');
    expect(checkHop('https://example.com:443/x', null, 0).mode).toBe('public');
  });

  it('refuses what is not an http(s) URL as invalid', () => {
    for (const url of ['not a url', 'ftp://x.example/', 'file:///etc/passwd', 'https://u:p@x.example/']) {
      expect(
        thrown(() => checkHop(url, null, 0)),
        url,
      ).toMatchObject({ code: 'invalid_url', phase: 'url' });
      expect(
        thrown(() => checkHop(url, hosts, 0)),
        url,
      ).toMatchObject({ code: 'invalid_url', phase: 'url' });
    }
    expect(thrown(() => checkHop('ftp://x.example/', null, 0)).host).toBeUndefined();
  });

  it('keeps the https-only answer for plain http with credentials on a public instance', () => {
    expect(() => checkHop('http://user:pw@example.com/x', null, 0)).toThrow(
      refusal('plain_http_not_allowed'),
    );
    expect(() => checkHop('https://user:pw@example.com/x', null, 0)).toThrow(refusal('invalid_url'));
  });

  it('accepts a URL object and returns its own copy', () => {
    const url = new URL('https://example.com/x');
    const hop = checkHop(url, null, 0);
    expect(hop).toMatchObject({ mode: 'public', index: 0 });
    expect(hop.url.href).toBe('https://example.com/x');
    expect(hop.url).not.toBe(url);
  });

  it('opens public https on another port only through a name:port entry', () => {
    const hosts = parsePrivateHosts('api.example.com:8443')!;
    expect(checkHop('https://api.example.com:8443/v1', hosts, 0).mode).toBe('mixed');
    expect(() => checkHop('https://api.example.com:9443/v1', hosts, 0)).toThrow(
      expect.objectContaining({ code: 'port_not_allowed', host: 'api.example.com' }),
    );
    expect(() => checkHop('http://api.example.com:8443/v1', null, 0)).toThrow(
      expect.objectContaining({ code: 'plain_http_not_allowed' }),
    );
  });

  it('refuses https on another port without a list, whatever the address', () => {
    expect(() => checkHop('https://api.example.com:8443/v1', null, 0)).toThrow(refusal('port_not_allowed'));
    // The port is checked first, as on a public instance; either way nothing is sent.
    expect(() => checkHop('https://10.0.0.5:8443/', null, 0)).toThrow(refusal('port_not_allowed'));
  });

  it('classifies hops when a list is passed', () => {
    expect(checkHop('http://homeassistant.lan:8123/api/states', hosts, 0).mode).toBe('lan');
    // A name listed without a port keeps the plain behaviour: another port means every address must be listed.
    expect(checkHop('https://homeassistant.lan:8123/', hosts, 0).mode).toBe('lan');
    expect(checkHop('https://homeassistant.lan/', hosts, 0).mode).toBe('mixed');
    expect(checkHop('https://proxmox.home.arpa:8006/', hosts, 0).mode).toBe('lan');
    expect(checkHop('https://api.example.com/', hosts, 0).mode).toBe('mixed');
    expect(checkHop('http://192.168.1.10:9090/', hosts, 0).mode).toBe('lan');
    expect(checkHop('http://3232235786:9090/', hosts, 0).url.hostname).toBe('192.168.1.10');
    expect(checkHop('https://8.8.8.8/', hosts, 0).mode).toBe('public');
  });

  it('leaves an unlisted name on http or another port to the lookup, which a range may open', () => {
    const range = parse('192.168.1.0/24');
    expect(checkHop('http://printer.example/', range, 0).mode).toBe('lan');
    expect(checkHop('https://printer.example:8443/', range, 0).mode).toBe('lan');
    expect(checkHop('http://printer.example:631/', range, 0).mode).toBe('lan');
  });

  it('refuses literals the list does not cover, in every spelling', () => {
    for (const [url, host] of [
      ['http://192.168.2.1/', '192.168.2.1'],
      ['http://3232236033/', '192.168.2.1'],
      ['http://0300.0250.2.1/', '192.168.2.1'],
      ['http://[::ffff:c0a8:201]/', '::ffff:c0a8:201'],
      ['https://127.0.0.1/', '127.0.0.1'],
      ['http://0x7f.1/', '127.0.0.1'],
      ['https://169.254.169.254/', '169.254.169.254'],
    ] as const) {
      expect(
        thrown(() => checkHop(url, hosts, 0)),
        url,
      ).toMatchObject({ code: 'blocked_address', host });
    }
    expect(() => checkHop('http://8.8.8.8/', hosts, 0)).toThrow(
      refusal('plain_http_not_allowed', { host: '8.8.8.8' }),
    );
    expect(() => checkHop('https://8.8.8.8:8443/', hosts, 0)).toThrow(
      refusal('port_not_allowed', { host: '8.8.8.8' }),
    );
  });

  it('keeps an address entry with a port to that port for a literal', () => {
    const ported = parse('192.168.1.5:8080, [fd00::5]:8443, 8.8.8.8:8443');
    expect(checkHop('http://192.168.1.5:8080/', ported, 0).mode).toBe('lan');
    expect(() => checkHop('http://192.168.1.5:8081/', ported, 0)).toThrow(
      refusal('blocked_address', { host: '192.168.1.5' }),
    );
    expect(() => checkHop('http://192.168.1.5/', ported, 0)).toThrow(refusal('blocked_address'));
    expect(checkHop('https://[fd00::5]:8443/', ported, 0).mode).toBe('lan');
    expect(() => checkHop('https://[fd00::5]/', ported, 0)).toThrow(
      refusal('blocked_address', { host: 'fd00::5' }),
    );
    expect(checkHop('https://8.8.8.8:8443/', ported, 0).mode).toBe('lan');
    expect(() => checkHop('https://8.8.8.8:9443/', ported, 0)).toThrow(refusal('port_not_allowed'));
    expect(checkHop('https://8.8.8.8/', ported, 0).mode).toBe('public');
  });

  it('opens a metadata address only for an entry naming it exactly', () => {
    expect(() => checkHop('http://169.254.169.254/', parse('169.254.0.0/16'), 0)).toThrow(
      refusal('blocked_address', { host: '169.254.169.254' }),
    );
    expect(checkHop('http://169.254.169.254/', parse('169.254.169.254'), 0).mode).toBe('lan');
    expect(checkHop('http://169.254.169.254/latest', parse('169.254.169.254:80'), 0).mode).toBe('lan');
    expect(() => checkHop('http://169.254.169.254:81/latest', parse('169.254.169.254:80'), 0)).toThrow(
      refusal('blocked_address'),
    );
    // A range opens other link-local literals, but never the metadata address inside it.
    expect(checkHop('http://169.254.1.1/', parse('169.254.0.0/16'), 0).mode).toBe('lan');
  });

  it('keeps a name listed with ports to those ports', () => {
    const box = parse('box.lan:3000');
    expect(checkHop('http://box.lan:3000/', box, 0).mode).toBe('lan');
    expect(checkHop('https://box.lan:3000/', box, 0).mode).toBe('mixed');
    for (const url of [
      'http://box.lan:3001/',
      'https://box.lan/',
      'http://box.lan/',
      'http://BOX.lan.:3001/',
    ]) {
      expect(
        thrown(() => checkHop(url, box, 0)),
        url,
      ).toMatchObject({
        code: 'port_not_allowed',
        phase: 'url',
        hop: 0,
      });
    }
    expect(thrown(() => checkHop('http://box.lan:3001/', box, 0)).host).toBe('box.lan');
    // Another entry that lists the name for every port wins over the port.
    expect(checkHop('http://box.lan:3001/', parse('*.lan, box.lan:3000'), 0).mode).toBe('lan');
    // ... and keeps its plain behaviour: https on another port reaches only the list's addresses.
    expect(checkHop('https://box.lan:3000/', parse('*.lan, box.lan:3000'), 0).mode).toBe('lan');
    const both = parse('box.lan, box.lan:8443');
    expect(checkHop('https://box.lan:8443/', both, 0).mode).toBe('lan');
    expect(checkHop('https://box.lan:8444/', both, 0).mode).toBe('lan');
    expect(checkHop('https://box.lan/', both, 0).mode).toBe('mixed');
    // An unlisted name is still left to the lookup.
    expect(checkHop('http://other.lan:3001/', box, 0).mode).toBe('lan');
  });

  it('matches names with ports in any spelling: case, trailing dot, IDN', () => {
    const media = parse(' Media-App:3000 , [::1], status.lan. ');
    expect(checkHop('http://media-app:3000/api', media, 0).mode).toBe('lan');
    expect(() => checkHop('http://media-app:3001/api', media, 0)).toThrow(refusal('port_not_allowed'));
    expect(checkHop('http://[::1]:9/', media, 0).mode).toBe('lan');
    expect(checkHop('http://STATUS.lan./', media, 0).mode).toBe('lan');
    expect(checkHop('https://Homeassistant.LAN./', hosts, 0).mode).toBe('mixed');
    expect(checkHop('http://HomeAssistant.LAN.:8123/', hosts, 0).mode).toBe('lan');
    const api = parse('api.example.com:8443, bücher.lan:8443');
    expect(checkHop('https://API.example.com.:8443/', api, 0).mode).toBe('mixed');
    expect(() => checkHop('https://api.example.com.:9443/', api, 0)).toThrow(refusal('port_not_allowed'));
    expect(checkHop('https://bücher.lan:8443/', api, 0).mode).toBe('mixed');
    expect(checkHop('https://xn--bcher-kva.lan:8443/', api, 0).mode).toBe('mixed');
    expect(() => checkHop('https://bücher.lan:8444/', api, 0)).toThrow(refusal('port_not_allowed'));
  });

  it('refuses an IPv6 address with a zone id without crashing', () => {
    for (const list of [null, parse('fe80::/10'), parse('fe80::1')]) {
      for (const url of [
        'https://[fe80::1%25eth0]/',
        'http://[fe80::1%eth0]/',
        'https://[fe80::1%25eth0]:8443/',
      ]) {
        const error = thrown(() => checkHop(url, list, 0));
        expect(['invalid_url', 'blocked_address'], url).toContain(error.code);
        expect(error.phase).toBe('url');
      }
    }
  });

  it('marks a refusal of the URL as written with hop 0 and phase url', () => {
    for (const url of ['http://example.com/x', 'https://10.0.0.1/x', 'https://example.com:8443/x', 'nope']) {
      expect(
        thrown(() => checkHop(url, null, 0)),
        url,
      ).toMatchObject({ hop: 0, phase: 'url' });
    }
    expect(thrown(() => checkHop('https://10.0.0.1/x', null, 2))).toMatchObject({ hop: 2, phase: 'url' });
  });

  it('builds structured errors without a cause', () => {
    const error = thrown(() => checkHop('https://10.0.0.1/x', null, 0));
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe('SafeFetchError');
    expect(error.message).toBe('Address is in a private or local network');
    expect(error.cause).toBeUndefined();
    expect('cause' in error).toBe(false);
    expect('host' in thrown(() => checkHop('nope', null, 0))).toBe(false);
  });

  it('never puts the path or query into an error', () => {
    expect.assertions(2);
    try {
      checkHop('http://10.0.0.1/p?api_key=sekret-canary', null, 0);
    } catch (e) {
      expect(JSON.stringify({ ...(e as object), m: (e as Error).message })).not.toMatch(/sekret-canary|\/p/);
      expect((e as Error).cause).toBeUndefined();
    }
  });

  it('never puts the path or query into any refusal', () => {
    const from = checkHop('https://a.example/', null, 0);
    const errors = [
      thrown(() => checkHop('http://10.0.0.1/p?api_key=sekret-canary', hosts, 0)),
      thrown(() => checkHop('https://10.0.0.1/p?api_key=sekret-canary', null, 0)),
      thrown(() => checkHop('https://example.com:8443/p?api_key=sekret-canary', null, 0)),
      thrown(() => checkHop('ftp://example.com/p?api_key=sekret-canary', null, 0)),
      thrown(() => checkHop('https://u:sekret-canary@example.com/p', null, 0)),
      thrown(() => redirectTarget(from, 'http://a.example/p?api_key=sekret-canary', null)),
      thrown(() => redirectTarget(from, 'https://10.0.0.1/p?api_key=sekret-canary', null)),
      thrown(() => redirectTarget(from, 'http://[/p?api_key=sekret-canary', null)),
    ];
    for (const e of errors) {
      expect(JSON.stringify({ ...e, m: e.message })).not.toMatch(/sekret-canary|\/p/);
      expect(e.stack).not.toMatch(/sekret-canary/);
      expect(e.cause).toBeUndefined();
    }
  });
});

describe('redirect targets', () => {
  it('marks a redirect target with its hop index', () => {
    const first = checkHop('https://a.example/', null, 0);
    expect(() => redirectTarget(first, 'http://a.example/', null)).toThrow(
      expect.objectContaining({ code: 'redirect_rejected', hop: 1, phase: 'url' }),
    );
  });

  it('checks a redirect target like the first hop, as a later hop', () => {
    const from = checkHop('https://a.example/', null, 0);
    expect(thrown(() => redirectTarget(from, 'https://10.0.0.1/x', null))).toMatchObject({
      code: 'blocked_address',
      hop: 1,
      phase: 'url',
      host: '10.0.0.1',
    });
    expect(() => redirectTarget(from, 'https://169.254.169.254/latest', null)).toThrow(
      refusal('blocked_address'),
    );
    const later = redirectTarget(checkHop('https://a.example/', null, 2), '/next', null);
    expect(later).toMatchObject({ index: 3, mode: 'public' });
    expect(later.url.href).toBe('https://a.example/next');
  });

  it('refuses a malformed redirect location', () => {
    const from = checkHop('http://192.168.1.10/a', hosts, 0);
    expect(thrown(() => redirectTarget(from, 'http://[', hosts))).toMatchObject({
      code: 'redirect_rejected',
      hop: 1,
      phase: 'url',
    });
  });

  it('refuses a redirect from https:// down to http://, even into the list', () => {
    expect(() =>
      redirectTarget(checkHop('https://example.com/a', hosts, 0), 'http://192.168.1.10/x', hosts),
    ).toThrow(refusal('redirect_rejected', { hop: 1 }));
    const policy = parse('a.example');
    const from = checkHop('https://a.example/x', policy, 0);
    expect(() => redirectTarget(from, 'http://a.example/y', policy)).toThrow(refusal('redirect_rejected'));
    expect(redirectTarget(from, '/y', policy).url.href).toBe('https://a.example/y');
  });

  it('follows http inside the list and stops at an address it does not cover', () => {
    const from = checkHop('http://192.168.1.10/a', hosts, 0);
    const next = redirectTarget(from, '/b', hosts);
    expect(next).toMatchObject({ mode: 'lan', index: 1 });
    expect(next.url.href).toBe('http://192.168.1.10/b');
    expect(thrown(() => redirectTarget(from, 'http://192.168.2.1/', hosts))).toMatchObject({
      code: 'blocked_address',
      hop: 1,
      host: '192.168.2.1',
    });
  });
});
