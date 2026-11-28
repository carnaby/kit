/**
 * Address classification: which IP addresses a guarded request may never reach, and the canonical spelling used to
 * compare them.
 */
import { BlockList, isIP } from 'node:net';

/**
 * Ranges never reachable from a credentialed request. IPv6 forms that embed IPv4 (mapped, compatible,
 * NAT64, 6to4, Teredo) are blocked wholesale, because the URL parser normalises them into shapes that
 * string checks miss.
 */
const BLOCKED = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
] as const) {
  BLOCKED.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['::', 96], // unspecified, loopback and IPv4-compatible
  ['::ffff:0:0:0', 96], // IPv4-translated (SIIT)
  ['64:ff9b::', 96], // NAT64
  ['64:ff9b:1::', 48],
  ['100::', 64], // discard
  ['100:0:0:1::', 64],
  ['2001::', 23], // IETF protocol assignments incl. Teredo
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4
  ['3fff::', 20], // documentation
  ['5f00::', 16], // SRv6 SIDs
  ['fc00::', 7], // unique local
  ['fe80::', 10], // link local
  ['fec0::', 10], // site local
  ['ff00::', 8], // multicast
] as const) {
  BLOCKED.addSubnet(net, prefix, 'ipv6');
}
const IPV4_MAPPED = new BlockList();
IPV4_MAPPED.addSubnet('::ffff:0:0', 96, 'ipv6');
/** Everything outside 2000::/3 is unallocated or special-purpose, so it is refused rather than listed. */
const GLOBAL_UNICAST = new BlockList();
GLOBAL_UNICAST.addSubnet('2000::', 3, 'ipv6');

/** The address part of a host as written in a URL: brackets and a zone id (`%eth0`, `%25eth0`) removed. */
function bareAddress(raw: string): string {
  return raw.replace(/^\[|\]$/g, '').split('%')[0] ?? '';
}

/** Whether an address is not a public one. Anything that is not an IP address counts as private. */
export function isPrivateAddress(raw: string): boolean {
  const ip = bareAddress(raw);
  const family = isIP(ip);
  if (family === 0) {
    return true;
  }
  if (family === 4) {
    return BLOCKED.check(ip, 'ipv4');
  }
  // An IPv4-mapped address is the IPv4 address it carries; Node checks it against the IPv4 rules.
  if (IPV4_MAPPED.check(ip, 'ipv6')) {
    return BLOCKED.check(ip, 'ipv6');
  }
  return !GLOBAL_UNICAST.check(ip, 'ipv6') || BLOCKED.check(ip, 'ipv6');
}

/** Cloud and container metadata services, which hand out credentials. */
export const METADATA_ADDRESSES: ReadonlySet<string> = new Set([
  '169.254.169.254', // AWS, GCP, Azure, OpenStack, DigitalOcean, ...
  '169.254.170.2', // AWS ECS task metadata
  '169.254.170.23', // AWS EKS Pod Identity
  'fd00:ec2::254', // AWS instance metadata over IPv6
  'fd00:ec2::23', // AWS EKS Pod Identity over IPv6
  'fd20:ce::254', // Google Cloud metadata over IPv6
  '100.100.100.200', // Alibaba Cloud
  '169.254.0.23', // Tencent Cloud
]);

/**
 * Link-local and cloud metadata endpoints. A listed *name* must never reach them (a LAN name that resolves there is
 * an attack, not a configuration); only an entry that is the literal IP may.
 */
const METADATA = new BlockList();
METADATA.addSubnet('169.254.0.0', 16, 'ipv4');
METADATA.addSubnet('fe80::', 10, 'ipv6');
for (const address of METADATA_ADDRESSES) {
  METADATA.addAddress(address, isIP(address) === 4 ? 'ipv4' : 'ipv6');
}

/** Whether an address is link-local or a cloud metadata endpoint. Anything that is not an IP address counts as one. */
export function isMetadataAddress(raw: string): boolean {
  const ip = bareAddress(raw);
  const family = isIP(ip);
  if (family === 0) {
    return true;
  }
  // An IPv4-mapped IPv6 address is checked against the IPv4 rules by Node's BlockList.
  return METADATA.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

/**
 * An IP address in the one spelling used for comparisons: IPv4 dotted, IPv6 compressed and lowercase, an IPv4-mapped
 * IPv6 address as the IPv4 address it carries. Other IPv6 forms that embed IPv4 (NAT64, 6to4, Teredo) stay IPv6 on
 * purpose: they are only reachable through an address entry that names them. Null for anything that is not an IP,
 * and for zone ids, which name an interface rather than an address.
 */
export function canonicalIp(raw: string): string | null {
  const bare = raw.replace(/^\[|\]$/g, '');
  const family = isIP(bare);
  if (family === 4) return bare;
  if (family !== 6 || bare.includes('%')) return null;
  const v6 = new URL(`http://[${bare}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v6);
  if (!mapped) return v6;
  const hi = Number.parseInt(mapped[1]!, 16);
  const lo = Number.parseInt(mapped[2]!, 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}
