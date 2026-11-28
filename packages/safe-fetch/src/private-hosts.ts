/**
 * The private-hosts allowlist: the hosts on the operator's own network that a guarded request may reach, also over
 * plain http:// and on any port. Empty (the default) means none.
 *
 * Entries are host names (exact, or "*.lan" for every name below lan), IP addresses and CIDR ranges. A name or an
 * address may carry a port ("media-app:3000", "[::1]:8080"); an entry without one allows every port. A name entry
 * trusts that name's DNS answers only into the ordinary LAN ranges below: loopback and every other special range opens
 * only through an address entry that covers it. Link-local and cloud metadata addresses are never reached through a
 * name, whatever entry covers them: only a URL naming the IP itself reaches them, link-local through an entry that
 * covers it, a metadata address only through an entry naming exactly that address. `allowsAddress` is meant to be asked inside the socket's DNS lookup, so the address that is
 * checked is the one connected to, and a DNS answer that changes cannot lead anywhere the list does not allow. The
 * lookup does not know the port, so a name's port restriction is enforced by the caller from the URL, through
 * `listsHost` or `namePorts`. The port of an address entry limits only URLs that name that IP literally:
 * through DNS, such an entry opens nothing.
 */
import { BlockList, isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { canonicalIp, isMetadataAddress, METADATA_ADDRESSES } from './addresses.ts';

export interface PrivateHosts {
  /** The entries in their canonical spelling, for the startup log. */
  readonly entries: readonly string[];
  /**
   * Whether a URL's host is listed itself for this port: a name entry, or an IP literal that an address entry covers.
   * An entry with a port lists the host on that port only.
   */
  listsHost(host: string, port: number): boolean;
  /**
   * The ports name entries list a host on: null when no name entry (exact or `*.suffix`) lists it, 'any' when one
   * without a port does, otherwise the sorted distinct ports. Lets the caller enforce a name's ports, which the
   * lookup cannot see.
   */
  namePorts(host: string): 'any' | readonly number[] | null;
  /**
   * Whether a connection to `ip`, which `host` resolved to (or is), is allowed, whatever the port. A name never gets
   * a link-local or metadata address; only the IP literal itself can.
   */
  allowsAddress(host: string, ip: string): boolean;
}

/** An entry the list refuses to start with; the message names the entry and what to write instead. */
export class PrivateHostsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PrivateHostsError';
  }
}

/**
 * Address ranges kept per family. One BlockList for both would let an IPv6 rule that covers ::ffff:0:0/96 (such as
 * "::1/64") match every IPv4 query; canonical addresses are never IPv4-mapped, so the family picks the list.
 */
class Ranges {
  private readonly v4 = new BlockList();
  private readonly v6 = new BlockList();

  addAddress(ip: string): void {
    if (isIP(ip) === 4) this.v4.addAddress(ip, 'ipv4');
    else this.v6.addAddress(ip, 'ipv6');
  }

  addSubnet(ip: string, prefix: number): void {
    if (isIP(ip) === 4) this.v4.addSubnet(ip, prefix, 'ipv4');
    else this.v6.addSubnet(ip, prefix, 'ipv6');
  }

  has(ip: string): boolean {
    return isIP(ip) === 4 ? this.v4.check(ip, 'ipv4') : this.v6.check(ip, 'ipv6');
  }
}

/** The 128-bit (or 32-bit) value of a canonical IP address. */
function toBig(ip: string): bigint {
  if (isIP(ip) === 4) return ip.split('.').reduce((n, part) => (n << 8n) | BigInt(part), 0n);
  const [head = '', tail] = ip.split('::');
  const groups = (s: string) => (s ? s.split(':') : []);
  const left = groups(head);
  const right = tail === undefined ? [] : groups(tail);
  const zeros = Array<string>(8 - left.length - right.length).fill('0');
  return [...left, ...zeros, ...right].reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n);
}

/** The first address of the range, so a stored and logged entry names the network ("192.168.1.77/24" is .1.0/24). */
function networkOf(ip: string, prefix: number): string {
  const v4 = isIP(ip) === 4;
  const width = v4 ? 32n : 128n;
  const mask = ((1n << BigInt(prefix)) - 1n) << (width - BigInt(prefix));
  const net = toBig(ip) & mask;
  if (v4) return [24n, 16n, 8n, 0n].map((shift) => (net >> shift) & 255n).join('.');
  const groups = Array.from({ length: 8 }, (_, i) => ((net >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  return canonicalIp(groups.join(':')) ?? ip;
}

/** Whether an IPv6 range contains ::ffff:0:0, the start of the IPv4-mapped block. */
function coversMappedSpace(network: string, prefix: number): boolean {
  const mapped = 0xffffn << 32n;
  const mask = ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
  return (mapped & mask) === toBig(network);
}

// NEVER and LAN below are deliberately independent of the default block list: they say what an operator's list may
// open, not what is blocked by default.

/** Never a host: "this network" (0.0.0.0 reaches the machine itself on Linux), multicast, reserved and broadcast. */
const NEVER = new Ranges();
NEVER.addSubnet('0.0.0.0', 8);
NEVER.addSubnet('224.0.0.0', 3);
NEVER.addAddress('::');
NEVER.addSubnet('ff00::', 8);

/** Where a name entry's DNS answers may lead: home, office and VPN ranges. */
const LAN = new Ranges();
LAN.addSubnet('10.0.0.0', 8);
LAN.addSubnet('172.16.0.0', 12);
LAN.addSubnet('192.168.0.0', 16);
LAN.addSubnet('100.64.0.0', 10); // carrier-grade NAT, also Tailscale
LAN.addSubnet('fc00::', 7); // unique local

/** A range broader than this would make the guard pointless; fc00::/7 (all unique-local) is the broadest sensible one. */
const MIN_PREFIX = { 4: 8, 6: 7 } as const;
const NAME = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/;
const USAGE =
  'write host names (homeassistant.lan, *.lan), IP addresses (192.168.1.20) or CIDR ranges (192.168.1.0/24), without http://, optionally with :port on a name or address';

function canonicalName(raw: string): string {
  return domainToASCII(
    raw
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/\.$/, ''),
  );
}

/** Splits an optional `:port` off an entry: `name:port`, `1.2.3.4:port`, `[v6]:port`. A bare IPv6 address has none. */
function splitPort(entry: string): { host: string; port: string | null } {
  const bracketed = /^(\[[^\]]*\]):(\d*)$/.exec(entry);
  if (bracketed) return { host: bracketed[1] ?? '', port: bracketed[2] ?? '' };
  const plain = /^([^:]*):(\d*)$/.exec(entry);
  if (plain) return { host: plain[1] ?? '', port: plain[2] ?? '' };
  return { host: entry, port: null };
}

/** Ports an entry allows for a host: a set, or null for every port. */
type Ports = Set<number> | null;

function addPort(map: Map<string, Ports>, key: string, port: number | null): void {
  if (port === null) map.set(key, null);
  else if (map.get(key) !== null) map.set(key, (map.get(key) ?? new Set<number>()).add(port));
}

const allowsPort = (ports: Ports | undefined, port: number): boolean =>
  ports === null || ports?.has(port) === true;

/**
 * Parses a comma- or whitespace-separated list. Empty input means no list (`null`); an entry that cannot be used
 * throws a `PrivateHostsError` naming `envName` and that entry only.
 */
export function parsePrivateHosts(
  raw: string | undefined,
  opts: { envName?: string } = {},
): PrivateHosts | null {
  const envName = opts.envName ?? 'ALLOW_PRIVATE_HOSTS';
  const items = (raw ?? '').split(/[\s,]+/).filter(Boolean);
  if (items.length === 0) return null;
  const names = new Map<string, Ports>();
  const suffixes: string[] = [];
  /** Addresses an entry names exactly, with the ports it allows. */
  const exact = new Map<string, Ports>();
  /** Every address an entry without a port opens: ranges and exact addresses. */
  const ranges = new Ranges();
  const entries: string[] = [];
  const refuse = (item: string, why: string) => new PrivateHostsError(`${envName} entry "${item}" ${why}`);
  const thisMachine =
    'names this machine, which only an address entry can open: list 127.0.0.1 (and ::1) instead';

  for (const item of items) {
    const entry = item.toLowerCase();
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(entry)) throw refuse(item, `has a scheme: ${USAGE}`);
    if (entry.includes('@')) throw refuse(item, `has a user name: ${USAGE}`);

    const { host: entryHost, port: portText } = splitPort(entry);
    let port: number | null = null;
    if (portText !== null) {
      port = portText === '' ? 0 : Number(portText);
      if (port < 1 || port > 65535) throw refuse(item, `has an invalid port: ${USAGE}`);
      if (entryHost.includes('/')) throw refuse(item, `is a range with a port: ${USAGE}`);
      if (entryHost.startsWith('*.')) throw refuse(item, `is a wildcard with a port: ${USAGE}`);
    }
    const portSuffix = port === null ? '' : `:${port}`;

    const slash = entry.indexOf('/');
    if (slash >= 0) {
      const addr = entry.slice(0, slash);
      const bits = entry.slice(slash + 1);
      const ip = isIP(addr) ? canonicalIp(addr) : null;
      const version = ip ? (isIP(ip) as 4 | 6) : null;
      const prefix = Number(bits);
      if (
        !ip ||
        !version ||
        version !== isIP(addr) ||
        !/^\d{1,3}$/.test(bits) ||
        prefix > (version === 4 ? 32 : 128)
      )
        throw refuse(item, `is not a CIDR range: ${USAGE}`);
      if (prefix < MIN_PREFIX[version])
        throw refuse(
          item,
          `is too broad: a range must be at least /${MIN_PREFIX[version]} for IPv${version}`,
        );
      if (prefix === (version === 4 ? 32 : 128) && METADATA_ADDRESSES.has(ip))
        throw refuse(item, `is a metadata address; list the exact address ${ip} without /${prefix}`);
      const network = networkOf(ip, prefix);
      // Node's BlockList matches IPv4 queries against IPv6 rules that cover ::ffff:0:0/96, so such a range would
      // silently open every IPv4 address.
      if (version === 6 && coversMappedSpace(network, prefix))
        throw refuse(item, 'covers IPv4-mapped addresses; list IPv4 ranges as IPv4 instead');
      // Same reason as the single-address refusal below: the range could never connect, so listing it only misleads.
      if (NEVER.has(network))
        throw refuse(
          item,
          'is not a host address range: it starts where nothing ever connects (unspecified, multicast)',
        );
      ranges.addSubnet(network, prefix);
      entries.push(`${network}/${prefix}`);
      continue;
    }

    const ip = canonicalIp(entryHost);
    if (ip) {
      if (NEVER.has(ip))
        throw refuse(item, 'is not a host address; to reach this machine, list 127.0.0.1 or ::1');
      addPort(exact, ip, port);
      if (port === null) ranges.addAddress(ip);
      entries.push(port !== null && isIP(ip) === 6 ? `[${ip}]${portSuffix}` : `${ip}${portSuffix}`);
      continue;
    }

    if (entryHost.startsWith('*.')) {
      const suffix = canonicalName(entryHost.slice(2));
      if (!suffix || !NAME.test(suffix)) throw refuse(item, `is not a host name: ${USAGE}`);
      // "*.1" would become "*.0.0.0.1" in the URL parser's eyes and match no name, silently.
      if (/^\d+$/.test(suffix.slice(suffix.lastIndexOf('.') + 1)))
        throw refuse(item, `is not a host name (the last label is numeric): ${USAGE}`);
      if (suffix === 'localhost' || suffix.endsWith('.localhost')) throw refuse(item, thisMachine);
      suffixes.push(suffix);
      entries.push(`*.${suffix}`);
      continue;
    }

    // The URL parser reads "3232235786" and "0x7f.1" as IPv4 addresses; an entry spelled that way would never match.
    let asUrl = '';
    try {
      asUrl = new URL(`http://${entryHost}/`).hostname;
    } catch {
      // Not a host at all; the name check below says so.
    }
    const parsedIp = asUrl ? canonicalIp(asUrl) : null;
    if (parsedIp) throw refuse(item, `is an IP address in an unusual notation; write ${parsedIp}`);
    const name = canonicalName(entryHost);
    if (!name || !NAME.test(name)) throw refuse(item, `is not a host name: ${USAGE}`);
    if (name === 'localhost' || name.endsWith('.localhost')) throw refuse(item, thisMachine);
    addPort(names, name, port);
    entries.push(`${name}${portSuffix}`);
  }

  const nameListed = (host: string, port?: number): boolean => {
    const name = canonicalName(host);
    if (!name || canonicalIp(name)) return false;
    if (suffixes.some((s) => name.endsWith(`.${s}`))) return true;
    return names.has(name) && (port === undefined || allowsPort(names.get(name), port));
  };

  const namePorts = (host: string): 'any' | readonly number[] | null => {
    const name = canonicalName(host);
    if (!name || canonicalIp(host) || canonicalIp(name)) return null;
    // A wildcard entry never has a port.
    if (suffixes.some((s) => name.endsWith(`.${s}`))) return 'any';
    if (!names.has(name)) return null;
    const ports = names.get(name) ?? null;
    return ports === null ? 'any' : Object.freeze([...ports].sort((a, b) => a - b));
  };

  const allowsAddress = (host: string, rawIp: string): boolean => {
    const ip = canonicalIp(rawIp);
    if (!ip || NEVER.has(ip)) return false;
    // A name that resolves to link-local or metadata is an attack, not a configuration: no entry opens them to it.
    if (canonicalIp(host) === null && isMetadataAddress(ip)) return false;
    // An exact entry with a port counts only for a URL naming that IP literally: `listsHost` has checked the port and
    // no DNS lookup happens. For a name the lookup cannot tell the port, so such an entry must not open the address.
    const literal = canonicalIp(host) === ip;
    if (METADATA_ADDRESSES.has(ip)) return exact.get(ip) === null || (exact.has(ip) && literal);
    if (ranges.has(ip) || (literal && exact.has(ip))) return true;
    return nameListed(host) && LAN.has(ip);
  };

  return {
    entries: Object.freeze(entries),
    allowsAddress,
    namePorts,
    listsHost: (host, port) => {
      const ip = canonicalIp(host);
      if (!ip) return nameListed(host, port);
      if (!allowsAddress(ip, ip)) return false;
      // A metadata address is opened only by an entry naming it; a range that covers it does not.
      if (METADATA_ADDRESSES.has(ip)) return allowsPort(exact.get(ip), port);
      return ranges.has(ip) || allowsPort(exact.get(ip), port);
    },
  };
}
