import { BlockList, isIPv4, isIPv6 } from 'node:net';

/** A parsed address. An IPv4 client seen by a dual-stack socket (`::ffff:192.0.2.1`) is an IPv4 address. */
export type Ip = { family: 4; text: string } | { family: 6; groups: number[] };

/** Eight 16-bit groups of a valid IPv6 address without a zone. */
function ipv6Groups(address: string): number[] {
  let text = address;
  const dotted = text.lastIndexOf(':') + 1;
  if (text.includes('.')) {
    const [a = 0, b = 0, c = 0, d = 0] = text.slice(dotted).split('.').map(Number);
    text = `${text.slice(0, dotted)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = '', tail] = text.split('::');
  const left = head === '' ? [] : head.split(':');
  const right = tail ? tail.split(':') : [];
  const zeros = tail === undefined ? [] : Array<string>(8 - left.length - right.length).fill('0');
  return [...left, ...zeros, ...right].map((group) => Number.parseInt(group, 16));
}

/** Reads exactly one address, with or without an IPv6 zone; anything else is null. */
export function parseIp(text: string): Ip | null {
  // Built from numbers, never a slice of the input: a slice would keep the whole header alive in memory.
  if (isIPv4(text)) return { family: 4, text: text.split('.').map(Number).join('.') };
  if (!isIPv6(text)) return null;
  const groups = ipv6Groups(text.split('%', 1)[0] as string);
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const [high, low] = [groups[6] as number, groups[7] as number];
    return { family: 4, text: `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}` };
  }
  return { family: 6, groups };
}

function masked(groups: readonly number[], prefix: number): number[] {
  return groups.map((group, i) => {
    const bits = Math.min(16, Math.max(0, prefix - i * 16));
    return group & (0xffff << (16 - bits)) & 0xffff;
  });
}

/** An IPv4 address as it is, an IPv6 address as its network. `prefix` is at most 64. */
export function networkKey(ip: Ip, prefix: number): string {
  if (ip.family === 4) return ip.text;
  const groups = masked(ip.groups, prefix).slice(0, 4);
  while (groups.at(-1) === 0) groups.pop();
  return `${groups.map((group) => group.toString(16)).join(':')}::/${prefix}`;
}

/** The wider network an IPv6 key made by `networkKey` belongs to; null for any other key. */
export function widerNetwork(clientKey: string, prefix: 48): string | null {
  const match = /^([0-9a-f:]{2,40})\/(\d\d)$/.exec(clientKey);
  if (!match) return null;
  const length = Number(match[2]);
  if (length <= prefix || length > 64) return null;
  const ip = parseIp(match[1] as string);
  return ip?.family === 6 ? networkKey(ip, prefix) : null;
}

function addTrusted(list: BlockList, entry: string): boolean {
  const [address = '', length, ...rest] = entry.split('/');
  const ip = address.includes('%') ? null : parseIp(address);
  // An IPv4-mapped entry would never match, because such clients are read as IPv4.
  if (!ip || rest.length > 0 || (ip.family === 4 && address.includes(':'))) return false;
  const family = ip.family === 4 ? 'ipv4' : 'ipv6';
  if (length === undefined) {
    list.addAddress(address, family);
    return true;
  }
  const bits = Number(length);
  if (!/^[1-9]\d{0,2}$/.test(length) || bits > (ip.family === 4 ? 32 : 128)) return false;
  const groups =
    ip.family === 6
      ? ip.groups
      : ip.text.split('.').reduce<number[]>((all, part, i) => {
          if (i % 2 === 0) all.push(Number(part) << 8);
          else all.push((all.pop() as number) | Number(part));
          return all;
        }, []);
  if (masked(groups, bits).some((group, i) => group !== groups[i])) return false;
  list.addSubnet(address, bits, family);
  return true;
}

/** A matcher for the application's own proxies. */
export function trustedList(entries: readonly string[]): (ip: Ip) => boolean {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new TypeError(
      'Client key: proxy.trusted must list at least one address or range of your own proxies',
    );
  }
  const list = new BlockList();
  entries.forEach((entry: unknown, i) => {
    if (typeof entry !== 'string' || !addTrusted(list, entry)) {
      throw new TypeError(
        `Client key: proxy.trusted[${i}] is not an IP address or a CIDR range (such as 192.0.2.0/24, with no address bits after the prefix, and not /0)`,
      );
    }
  });
  return (ip) =>
    ip.family === 4
      ? list.check(ip.text, 'ipv4')
      : list.check(ip.groups.map((group) => group.toString(16)).join(':'), 'ipv6');
}
