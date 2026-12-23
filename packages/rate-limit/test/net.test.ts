import { describe, expect, it } from 'vitest';
import { networkKey, parseIp, trustedList, widerNetwork } from '../src/net.ts';

function key(text: string, prefix = 64): string {
  const ip = parseIp(text);
  if (!ip) throw new Error('test address does not parse');
  return networkKey(ip, prefix);
}

describe('parseIp', () => {
  it.each([
    '',
    '1.2.3',
    '01.2.3.4',
    '1.2.3.4 ',
    ' 1.2.3.4',
    'example.com',
    '2001:db8::1/64',
    '[2001:db8::1]',
    '1:2',
  ])('refuses %j', (text) => {
    expect(parseIp(text)).toBeNull();
  });

  it('ignores the zone', () => {
    expect(parseIp('fe80::1%eth0')).toEqual(parseIp('fe80::1'));
    expect(parseIp('fe80::1')).not.toBeNull();
  });

  it.each(['::ffff:192.0.2.1', '::ffff:c000:201', '::FFFF:C000:0201', '0:0:0:0:0:ffff:192.0.2.1'])(
    'reads %s as the IPv4 client it is',
    (text) => {
      expect(parseIp(text)).toEqual({ family: 4, text: '192.0.2.1' });
    },
  );
});

describe('networkKey', () => {
  it.each([
    ['2001:db8:1:2:3:4:5:6', 64, '2001:db8:1:2::/64'],
    ['2001:DB8:0001:0002::', 64, '2001:db8:1:2::/64'],
    ['2001:db8::1', 64, '2001:db8::/64'],
    ['2001:0:0:1::5', 64, '2001:0:0:1::/64'],
    ['::1', 64, '::/64'],
    ['2001:db8:1:2ff::', 56, '2001:db8:1:200::/56'],
    ['2001:db8:1:2ff::', 48, '2001:db8:1::/48'],
    ['64:ff9b::192.0.2.1', 64, '64:ff9b::/64'],
    ['192.0.2.1', 64, '192.0.2.1'],
  ])('%s at /%i is %s', (text, prefix, expected) => {
    expect(key(text, prefix)).toBe(expected);
  });
});

describe('widerNetwork', () => {
  it('derives the /48 of a narrower IPv6 key', () => {
    expect(widerNetwork('2001:db8:1:2::/64', 48)).toBe('2001:db8:1::/48');
    expect(widerNetwork('2001:db8:1:200::/56', 48)).toBe('2001:db8:1::/48');
    expect(widerNetwork('::/64', 48)).toBe('::/48');
  });

  it.each([
    '192.0.2.1',
    'unknown',
    '2001:db8:1::/48',
    'alice/64',
    '192.0.2.1/64',
    '2001:db8::/65',
    '2001:db8::',
    '',
    '/64',
  ])('has none for %j', (text) => {
    expect(widerNetwork(text, 48)).toBeNull();
  });
});

describe('trustedList', () => {
  const trusted = trustedList(['10.0.0.0/8', '192.0.2.7', '2001:db8::/32', '2001:db9::1']);
  const has = (text: string) => trusted(parseIp(text)!);

  it('matches addresses and ranges of both families', () => {
    for (const text of [
      '10.0.0.0',
      '10.255.1.2',
      '192.0.2.7',
      '::ffff:10.1.2.3',
      '2001:db8:ffff::1',
      '2001:db9::1',
    ]) {
      expect(has(text), text).toBe(true);
    }
    for (const text of ['11.0.0.1', '192.0.2.8', '2001:db9::2', '::1', '127.0.0.1']) {
      expect(has(text), text).toBe(false);
    }
  });

  it.each([
    '10.1.2.3/8',
    '0.0.0.0/0',
    '::/0',
    '10.0.0.0/33',
    '10.0.0.0/08',
    '10.0.0.0/',
    '10.0.0.0/8/8',
    '2001:db8::/129',
    '2001:db8::1/32',
    '::ffff:0:0/96',
    '::ffff:10.0.0.1',
    'localhost',
    'fe80::1%eth0',
    '',
  ])('refuses the entry %j without quoting it', (entry) => {
    let message = '';
    try {
      trustedList(['10.0.0.0/8', entry]);
    } catch (error) {
      expect(error).toBeInstanceOf(TypeError);
      message = (error as Error).message;
    }
    expect(message).toMatch(/^Client key: .*trusted\[1\]/);
    if (entry !== '') expect(message).not.toContain(entry);
  });

  it('refuses an empty list and a list of something else', () => {
    for (const bad of [[], undefined, null, '10.0.0.0/8', [7]]) {
      expect(() => trustedList(bad as unknown as string[])).toThrow(/^Client key: /);
    }
  });
});
