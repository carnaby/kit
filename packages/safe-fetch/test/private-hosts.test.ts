import { describe, expect, it } from 'vitest';
import { PrivateHostsError, parsePrivateHosts } from '../src/index.ts';

const parse = (raw: string) => parsePrivateHosts(raw)!;

describe('parsePrivateHosts', () => {
  it('is off for an empty or blank value', () => {
    expect(parsePrivateHosts(undefined)).toBeNull();
    expect(parsePrivateHosts('')).toBeNull();
    expect(parsePrivateHosts(' , ,')).toBeNull();
  });

  it('keeps every entry in its canonical spelling', () => {
    expect(
      parse(
        ' HomeAssistant.LAN., *.Home.Arpa 192.168.1.0/24,10.0.0.5, [FD00::1], ::ffff:192.168.1.7, bücher.lan, fd00::/8',
      ).entries,
    ).toEqual([
      'homeassistant.lan',
      '*.home.arpa',
      '192.168.1.0/24',
      '10.0.0.5',
      'fd00::1',
      '192.168.1.7',
      'xn--bcher-kva.lan',
      'fd00::/8',
    ]);
  });

  it('stores a range by its network address', () => {
    expect(parse('192.168.1.77/24, FD00:1:0:0:5::7/64').entries).toEqual(['192.168.1.0/24', 'fd00:1::/64']);
  });

  it('refuses entries it cannot use, saying what to write', () => {
    const refusals: [string, RegExp][] = [
      ['http://nas.lan', /without http:\/\//],
      ['nas.lan/api', /not a CIDR range/],
      ['0.0.0.0', /not a host address/],
      ['::', /not a host address/],
      ['224.0.0.1', /not a host address/],
      ['0.0.0.0/0', /too broad/],
      ['10.0.0.0/7', /too broad/],
      ['::/0', /too broad/],
      ['192.168.1.0/33', /not a CIDR range/],
      ['::ffff:192.168.1.0/120', /not a CIDR range/],
      ['localhost', /127\.0\.0\.1/],
      ['*.localhost', /127\.0\.0\.1/],
      ['3232235786', /write 192\.168\.1\.10/],
      ['0x7f.1', /write 127\.0\.0\.1/],
      ['192.168.001.010', /write 192\.168\.1\.8/],
      ['*', /not a host name/],
      ['fe80::1%eth0', /not a host name/],
      ['user@10.0.0.1', /user name/],
      ['*.1', /last label is numeric/],
      ['::1/64', /IPv4 instead/],
      ['::/8', /IPv4 instead/],
      ['::/7', /IPv4 instead/],
      ['169.254.169.254/32', /list the exact address 169\.254\.169\.254/],
      ['fd20:ce::254/128', /list the exact address fd20:ce::254/],
      ['0.0.0.0/8', /not a host address/],
      ['0.0.0.0/32', /not a host address/],
      ['::/128', /not a host address/],
      ['ff02::/16', /not a host address/],
      ['224.0.0.0/8', /not a host address/],
      ['255.255.255.255/32', /not a host address/],
    ];
    for (const [entry, message] of refusals) {
      expect(() => parsePrivateHosts(entry), entry).toThrow(PrivateHostsError);
      expect(() => parsePrivateHosts(entry), entry).toThrow(message);
    }
  });
});

describe('ports', () => {
  it('accepts an optional port on name and address entries', () => {
    const hosts = parsePrivateHosts(' Media-App:3000 , [::1], status.lan., 192.168.1.20:8080 ')!;
    expect(hosts.entries).toEqual(['media-app:3000', '::1', 'status.lan', '192.168.1.20:8080']);
    expect(hosts.listsHost('media-app', 3000)).toBe(true);
    expect(hosts.listsHost('media-app', 3001)).toBe(false);
    expect(hosts.listsHost('status.lan', 9999)).toBe(true);
    expect(hosts.listsHost('192.168.1.20', 8080)).toBe(true);
    expect(hosts.listsHost('192.168.1.20', 80)).toBe(false);
  });

  it('writes an IPv6 entry with a port in brackets', () => {
    const hosts = parsePrivateHosts('[FD00::1]:8080')!;
    expect(hosts.entries).toEqual(['[fd00::1]:8080']);
    expect(hosts.listsHost('[fd00::1]', 8080)).toBe(true);
    expect(hosts.listsHost('[fd00::1]', 80)).toBe(false);
  });

  it('lists an IPv6 address with a port by its bare or bracketed form', () => {
    const hosts = parsePrivateHosts('[::1]:8443')!;
    expect(hosts.listsHost('::1', 8443)).toBe(true);
    expect(hosts.listsHost('::1', 8444)).toBe(false);
    expect(hosts.listsHost('[::1]', 8443)).toBe(true);
  });

  it('lets an entry without a port win over one with a port for the same host', () => {
    const hosts = parsePrivateHosts('box.lan:81, box.lan, 10.0.0.5:81, 10.0.0.0/24')!;
    expect(hosts.listsHost('box.lan', 9)).toBe(true);
    expect(hosts.listsHost('10.0.0.5', 9)).toBe(true);
  });

  it('keeps a port-restricted metadata address closed to a range and to other ports', () => {
    const hosts = parsePrivateHosts('169.254.169.254:8080, 169.254.0.0/16')!;
    expect(hosts.listsHost('169.254.169.254', 8080)).toBe(true);
    expect(hosts.listsHost('169.254.169.254', 80)).toBe(false);
    expect(hosts.listsHost('169.254.1.1', 80)).toBe(true);
    expect(hosts.allowsAddress('169.254.169.254', '169.254.169.254')).toBe(true);
    expect(hosts.allowsAddress('attacker.example', '169.254.169.254')).toBe(false);
    expect(hosts.allowsAddress('box.lan', '169.254.169.254')).toBe(false);
  });

  it('opens an address entry with a port only for a URL naming that address', () => {
    const hosts = parsePrivateHosts('192.168.1.20:8080, 169.254.169.254:8080, 127.0.0.1:9000, box.lan:3000')!;
    for (const ip of ['192.168.1.20', '169.254.169.254', '127.0.0.1'])
      expect(hosts.allowsAddress('attacker.example', ip), ip).toBe(false);
    expect(hosts.allowsAddress('box.lan', '127.0.0.1')).toBe(false);
    expect(hosts.allowsAddress('192.168.1.20', '192.168.1.20')).toBe(true);
    expect(hosts.listsHost('192.168.1.20', 8080)).toBe(true);
    expect(hosts.listsHost('192.168.1.20', 80)).toBe(false);
    expect(parsePrivateHosts('box.lan, 127.0.0.1:9000')!.allowsAddress('box.lan', '127.0.0.1')).toBe(false);
    expect(parsePrivateHosts('box.lan, 127.0.0.1')!.allowsAddress('box.lan', '127.0.0.1')).toBe(true);
  });

  it('checks the address of a name regardless of the port, which the lookup does not know', () => {
    const hosts = parsePrivateHosts('media-app:3000')!;
    expect(hosts.allowsAddress('media-app', '192.168.1.5')).toBe(true);
    expect(hosts.allowsAddress('media-app', '127.0.0.1')).toBe(false);
  });

  it.each(['host:0', 'host:70000', 'host:', 'host:80x', '192.168.1.0/24:80', '*.lan:80'])(
    'refuses %s',
    (entry) => expect(() => parsePrivateHosts(entry)).toThrow(PrivateHostsError),
  );

  it('names the variable from envName and never the rest of the list', () => {
    expect(() => parsePrivateHosts('ok.lan, http://x', { envName: 'APP_ALLOW_PRIVATE_HOSTS' })).toThrow(
      /^APP_ALLOW_PRIVATE_HOSTS entry "http:\/\/x"/,
    );
    expect(() => parsePrivateHosts('http://x')).toThrow(/^ALLOW_PRIVATE_HOSTS entry "http:\/\/x"/);
  });

  it('normalises case, trailing dots and IDN the same way for entries and lookups', () => {
    const hosts = parsePrivateHosts('Homeassistant.LAN., bücher.lan')!;
    expect(hosts.listsHost('homeassistant.lan', 443)).toBe(true);
    expect(hosts.listsHost('HOMEASSISTANT.LAN.', 443)).toBe(true);
    expect(hosts.listsHost('xn--bcher-kva.lan', 443)).toBe(true);
  });

  it('opens loopback for a listed name only through an address entry that covers it', () => {
    const hosts = parsePrivateHosts('box.lan, 127.0.0.1')!;
    expect(hosts.allowsAddress('box.lan', '192.168.1.5')).toBe(true);
    expect(hosts.allowsAddress('box.lan', '127.0.0.1')).toBe(true);
    expect(hosts.allowsAddress('127.0.0.1', '127.0.0.1')).toBe(true);
    expect(parsePrivateHosts('box.lan')!.allowsAddress('box.lan', '127.0.0.1')).toBe(false);
  });

  it('never throws on a zone id or brackets, and never lists them', () => {
    const hosts = parsePrivateHosts('fe80::/10, ::ffff:127.0.0.1, box.lan')!;
    for (const host of ['[fe80::1%25eth0]', 'fe80::1%eth0', '[::ffff:7f00:1]', '[', ']', '', '[]'])
      expect(() => hosts.listsHost(host, 443), host).not.toThrow();
    expect(hosts.listsHost('[fe80::1%25eth0]', 443)).toBe(false);
    expect(hosts.listsHost('fe80::1%eth0', 443)).toBe(false);
    expect(hosts.allowsAddress('box.lan', 'fe80::1%eth0')).toBe(false);
  });
});

describe('matching', () => {
  const hosts = parse('homeassistant.lan, *.home.arpa, 192.168.1.0/24, 10.0.0.5, fd00:1::/64');

  it('lists names exactly or below a wildcard, whatever the case or a trailing dot', () => {
    for (const host of ['homeassistant.lan', 'HomeAssistant.LAN.', 'pve.home.arpa', 'a.b.home.arpa'])
      expect(hosts.listsHost(host, 443), host).toBe(true);
    for (const host of ['home.arpa', 'xhome.arpa', 'homeassistant.lan.evil.example', 'nas.lan'])
      expect(hosts.listsHost(host, 443), host).toBe(false);
  });

  it('lists IP literals an address entry covers, in any spelling', () => {
    for (const host of [
      '192.168.1.77',
      '[::ffff:192.168.1.77]',
      '::ffff:c0a8:14d',
      '10.0.0.5',
      '[fd00:1::9]',
    ])
      expect(hosts.listsHost(host, 443), host).toBe(true);
    for (const host of ['192.168.2.1', '10.0.0.6', '127.0.0.1', 'fd00:2::1'])
      expect(hosts.listsHost(host, 443), host).toBe(false);
  });

  it('lets a listed name reach only ordinary LAN ranges', () => {
    for (const ip of [
      '10.1.2.3',
      '172.20.0.2',
      '192.168.50.1',
      '100.101.102.103',
      'fd12::1',
      '::ffff:10.1.2.3',
    ])
      expect(hosts.allowsAddress('homeassistant.lan', ip), ip).toBe(true);
    for (const ip of [
      '127.0.0.1',
      '::1',
      '169.254.169.254',
      '169.254.10.10',
      'fe80::1',
      '0.0.0.0',
      '::',
      'fd00:ec2::254',
      '100.100.100.200',
      'fd20:ce::254',
      '64:ff9b::a01:203',
      '8.8.8.8',
      '2606:4700::1111',
      '224.0.0.251',
    ])
      expect(hosts.allowsAddress('homeassistant.lan', ip), ip).toBe(false);
  });

  it('lets any name reach an address that an address entry covers', () => {
    expect(hosts.allowsAddress('proxmox.example', '192.168.1.10')).toBe(true);
    expect(hosts.allowsAddress('proxmox.example', '::ffff:192.168.1.10')).toBe(true);
    expect(hosts.allowsAddress('proxmox.example', '10.0.0.6')).toBe(false);
    expect(hosts.allowsAddress('proxmox.example', '172.20.0.2')).toBe(false);
  });

  it('keeps IPv6 ranges from matching IPv4 addresses', () => {
    const v6 = parse('fd00::/8, ::1');
    for (const ip of ['127.0.0.1', '192.168.1.1', '8.8.8.8', '169.254.10.10'])
      expect(v6.allowsAddress('x', ip), ip).toBe(false);
    expect(v6.listsHost('8.8.8.8', 443)).toBe(false);
    expect(parse('192.168.1.0/24').allowsAddress('x', 'fd00::1')).toBe(false);
  });

  it('opens loopback only through an address entry, and metadata only through its exact address', () => {
    const local = parse('127.0.0.0/8, 169.254.0.0/16');
    expect(local.allowsAddress('x', '127.0.0.1')).toBe(true);
    // Link-local and metadata open only for a URL naming the IP; a name never reaches them.
    expect(local.allowsAddress('169.254.10.10', '169.254.10.10')).toBe(true);
    expect(local.allowsAddress('x', '169.254.10.10')).toBe(false);
    expect(local.allowsAddress('169.254.169.254', '169.254.169.254')).toBe(false);
    expect(parse('169.254.0.23').allowsAddress('169.254.0.23', '169.254.0.23')).toBe(true);
    expect(parse('169.254.0.23').allowsAddress('x', '169.254.0.23')).toBe(false);
    expect(local.allowsAddress('169.254.0.23', '169.254.0.23')).toBe(false);
    expect(local.allowsAddress('x', '0.0.0.0')).toBe(false);
    expect(parse('169.254.169.254').allowsAddress('169.254.169.254', '169.254.169.254')).toBe(true);
    expect(parse('169.254.169.254').allowsAddress('x', '169.254.169.254')).toBe(false);
    expect(parse('fd00::/8').allowsAddress('x', 'fd00:ec2::254')).toBe(false);
  });

  it('never lets a name reach a link-local or metadata address, whatever entry covers it', () => {
    const hosts = parse(
      'box.lan, *.lan, 169.254.0.0/16, 169.254.169.254, fe80::/10, fd00:ec2::254, 100.100.100.200',
    );
    for (const ip of [
      '169.254.1.1',
      '169.254.169.254',
      '::ffff:169.254.1.1',
      'fe80::1',
      'fd00:ec2::254',
      '100.100.100.200',
    ]) {
      for (const name of ['box.lan', 'nas.lan', 'attacker.example'])
        expect(hosts.allowsAddress(name, ip), `${name} ${ip}`).toBe(false);
    }
    // The IP literal itself keeps what its entry opens.
    for (const ip of ['169.254.1.1', '169.254.169.254', 'fe80::1', 'fd00:ec2::254', '100.100.100.200'])
      expect(hosts.allowsAddress(ip, ip), ip).toBe(true);
    // The same list still lets a listed name reach the LAN.
    expect(hosts.allowsAddress('box.lan', '192.168.1.5')).toBe(true);
  });
});

describe('namePorts', () => {
  it('is null for a host no name entry lists, including IP literals', () => {
    const list = parse('box.lan:3000, 192.168.1.5, 10.0.0.0/8, [fd00::5]:8443');
    expect(list.namePorts('other.lan')).toBeNull();
    expect(list.namePorts('lan')).toBeNull();
    expect(list.namePorts('192.168.1.5')).toBeNull();
    expect(list.namePorts('fd00::5')).toBeNull();
    expect(list.namePorts('[fd00::5]')).toBeNull();
  });

  it('is any for a name below a wildcard, which has no port', () => {
    const list = parse('*.lan, box.lan:3000');
    expect(list.namePorts('nas.lan')).toBe('any');
    expect(list.namePorts('box.lan')).toBe('any');
    expect(list.namePorts('lan')).toBeNull();
  });

  it('is any when an entry without a port lists the name, whatever other entries say', () => {
    expect(parse('box.lan:8443, box.lan').namePorts('box.lan')).toBe('any');
    expect(parse('box.lan, box.lan:8443').namePorts('box.lan')).toBe('any');
  });

  it('gives the sorted distinct ports of the name entries', () => {
    expect(parse('box.lan:8443').namePorts('box.lan')).toEqual([8443]);
    expect(parse('box.lan:8443, box.lan:3000, box.lan:8443').namePorts('box.lan')).toEqual([3000, 8443]);
  });

  it('normalises the host like listsHost: case, trailing dot, IDN', () => {
    const list = parse('Box.LAN.:3000, bücher.lan:8443');
    expect(list.namePorts('BOX.lan.')).toEqual([3000]);
    expect(list.namePorts('box.lan')).toEqual([3000]);
    expect(list.namePorts('bücher.lan')).toEqual([8443]);
    expect(list.namePorts('xn--bcher-kva.lan')).toEqual([8443]);
  });
});
