import { describe, expect, it } from 'vitest';
import { canonicalIp, isMetadataAddress, isPrivateAddress } from '../src/index.ts';
import { PRIVATE, PUBLIC } from './fixtures/ssrf-guard-vectors.ts';

/** Vectors ssrf-guard lets through and this package deliberately does not. */
const STRICTER = new Set([
  // Inside 192.0.0.0/24 (IETF protocol assignments); we block the whole /24 instead of carving out two hosts.
  '192.0.0.9',
  '192.0.0.10',
  // Not IP literals: anything that does not parse as an address is refused rather than guessed at.
  '::ffff:xyz',
  '::ffff:256.0.0.1',
  '1.2.3.4.5',
  '1..0.0',
  '256.0.0.1',
  '1.1.1.256',
  '9999999999',
]);

describe('isPrivateAddress', () => {
  it('treats private, loopback, link-local, CGNAT, metadata, NAT64 and mapped forms as private', () => {
    for (const ip of [
      '10.0.0.1',
      '127.0.0.1',
      '169.254.169.254',
      '100.64.0.1',
      '100.127.255.254',
      '192.168.1.1',
      '172.16.0.1',
      '0.0.0.0',
      '::1',
      '[::1]',
      '::',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:10.0.0.1',
      '::ffff:169.254.169.254',
      '::127.0.0.1',
      '::ffff:0:127.0.0.1',
      '64:ff9b::7f00:1',
      '64:ff9b::a9fe:a9fe',
      '2002:7f00:1::',
      '2001::1',
      'fe80::1',
      'fe80::1%eth0',
      'fc00::1',
      'fd00:ec2::254',
      '2001:db8::1',
      'ff02::1',
      'not-an-ip',
    ]) {
      expect(isPrivateAddress(ip), ip).toBe(true);
    }
  });

  it('treats ordinary public addresses as public', () => {
    for (const ip of ['8.8.8.8', '1.1.1.1', '100.128.0.1', '::ffff:8.8.8.8', '2606:4700:4700::1111']) {
      expect(isPrivateAddress(ip), ip).toBe(false);
    }
  });

  it.each(PRIVATE)('treats %s as private (cross-check vectors)', (ip) => {
    expect(isPrivateAddress(ip)).toBe(true);
  });

  it.each(PUBLIC.filter((ip) => !STRICTER.has(ip)))('treats %s as public', (ip) => {
    expect(isPrivateAddress(ip)).toBe(false);
  });

  it.each(['fe80::1%eth0', '[fe80::1%25eth0]', '[::ffff:127.0.0.1]', '::ffff:7f00:1', 'not-an-ip', ''])(
    'never throws and blocks %s',
    (raw) => {
      expect(isPrivateAddress(raw)).toBe(true);
    },
  );
});

describe('isMetadataAddress', () => {
  it('knows the union of metadata addresses', () => {
    for (const ip of [
      '169.254.169.254',
      '169.254.170.2',
      '169.254.170.23',
      'fd00:ec2::254',
      'fd00:ec2::23',
      'fd20:ce::254',
      '100.100.100.200',
      '169.254.0.23',
    ]) {
      expect(isMetadataAddress(ip), ip).toBe(true);
    }
    expect(isMetadataAddress('192.168.1.20')).toBe(false);
  });

  it('counts link-local and anything that is not an IP as metadata', () => {
    for (const ip of ['169.254.1.1', 'fe80::1', '[fe80::1%25eth0]', 'not-an-ip', '']) {
      expect(isMetadataAddress(ip), ip).toBe(true);
    }
  });
});

describe('canonicalIp', () => {
  it('gives one spelling per address and unwraps only IPv4-mapped IPv6', () => {
    expect(canonicalIp('[FD00:0:0::1]')).toBe('fd00::1');
    expect(canonicalIp('::ffff:192.168.1.7')).toBe('192.168.1.7');
    expect(canonicalIp('::ffff:c0a8:107')).toBe('192.168.1.7');
    expect(canonicalIp('64:ff9b::c0a8:107')).toBe('64:ff9b::c0a8:107');
    expect(canonicalIp('fe80::1%eth0')).toBeNull();
    expect(canonicalIp('nas.lan')).toBeNull();
  });
});
