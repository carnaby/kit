import { type Ip, networkKey, parseIp, trustedList } from './net.ts';

/** What the key is read from. Node's `req.headers` (lower-case names) and Fetch `Headers` both work. */
export interface ClientSource {
  /** The address of the connection itself, `req.socket.remoteAddress`. Never a value taken from a header. */
  remoteAddress?: string | undefined;
  headers: Headers | Record<string, string | string[] | undefined>;
}

export interface ClientKeyOptions {
  /**
   * How requests reach the application. There is no default, because a wrong guess either lets a client choose its own
   * key or gives everyone the same one.
   *
   * - `'none'`: clients connect directly; headers are never read.
   * - `{ trusted }`: addresses or CIDR ranges of your own proxies. `X-Forwarded-For` is read from the right, and only
   *   when the connection comes from one of them; the first address that is not a trusted proxy is the client.
   * - `{ trusted, clientIpHeader }`: the same, for a proxy that overwrites a header with the one client address
   *   (such as `CF-Connecting-IP`).
   * - `{ hops }`: only for a runtime that does not show the connection's address. The client is the `hops`-th entry of
   *   `X-Forwarded-For` from the right. Safe only if nobody can reach the application past the proxy.
   */
  proxy:
    | 'none'
    | { readonly trusted: readonly string[]; readonly clientIpHeader?: string }
    | { readonly hops: number };
  /** How much of an IPv6 address identifies a client: 64 (the default) down to 48 bits. */
  ipv6Prefix?: number;
}

/** Clients whose address is not known share this key, which errs towards limiting. */
const UNKNOWN = 'unknown';
const FORWARDED = 'x-forwarded-for';

function header(headers: ClientSource['headers'], name: string): string {
  let value: unknown;
  if (typeof (headers as Headers).get === 'function') value = (headers as Headers).get(name);
  // Only a header of the request itself, not what every object has, such as `constructor`.
  else if (Object.hasOwn(headers, name)) value = (headers as Record<string, unknown>)[name];
  if (Array.isArray(value)) return value.join(',');
  return typeof value === 'string' ? value : '';
}

/** One entry of `X-Forwarded-For`; some proxies add the port. */
function forwardedIp(entry: string | undefined): Ip | null {
  if (entry === undefined) return null;
  const text = entry.trim();
  const bracketed = /^\[([^\]]*)\](?::\d{1,5})?$/.exec(text);
  if (bracketed) return parseIp(bracketed[1] as string);
  return parseIp(/^[\d.]+:\d{1,5}$/.test(text) ? text.slice(0, text.indexOf(':')) : text);
}

type Read = (source: ClientSource) => Ip | null;

const socketIp: Read = ({ remoteAddress }) =>
  typeof remoteAddress === 'string' ? parseIp(remoteAddress) : null;

function readerFor(proxy: ClientKeyOptions['proxy']): Read {
  if (proxy === 'none') return socketIp;
  if (typeof proxy !== 'object' || proxy === null || 'trusted' in proxy === 'hops' in proxy) {
    throw new TypeError("Client key: proxy is required: 'none', { trusted: [...] } or { hops: 1 }");
  }
  if ('hops' in proxy) {
    const { hops } = proxy;
    if (!Number.isInteger(hops) || hops < 1 || hops > 10 || 'clientIpHeader' in proxy) {
      throw new TypeError(
        'Client key: proxy.hops must be a whole number from 1 to 10, with no other setting',
      );
    }
    return ({ headers }) => forwardedIp(header(headers, FORWARDED).split(',').at(-hops));
  }
  const isTrusted = trustedList(proxy.trusted);
  const { clientIpHeader } = proxy;
  if (clientIpHeader === undefined) {
    return (source) => {
      const socket = socketIp(source);
      if (!socket || !isTrusted(socket)) return socket;
      const entries = header(source.headers, FORWARDED).split(',');
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const ip = forwardedIp(entries[i]);
        if (!ip) return socket;
        if (!isTrusted(ip)) return ip;
      }
      return socket;
    };
  }
  const name = typeof clientIpHeader === 'string' ? clientIpHeader.toLowerCase() : '';
  if (!/^[a-z0-9-]+$/.test(name) || name === FORWARDED) {
    throw new TypeError(
      'Client key: proxy.clientIpHeader must name a header with a single address (X-Forwarded-For is read without it)',
    );
  }
  return (source) => {
    const socket = socketIp(source);
    if (!socket || !isTrusted(socket)) return socket;
    return parseIp(header(source.headers, name).trim()) ?? socket;
  };
}

/**
 * Makes the function that says who is asking: an IPv4 address, or the network of an IPv6 address, because one
 * subscriber has at least 2^64 IPv6 addresses to pick from. Nothing in a request makes it throw; a client whose
 * address cannot be told shares a key with the others like it.
 */
export function createClientKey(options: ClientKeyOptions): (source: ClientSource) => string {
  const read = readerFor(options?.proxy);
  const { ipv6Prefix = 64 } = options;
  if (!Number.isInteger(ipv6Prefix) || ipv6Prefix < 48 || ipv6Prefix > 64) {
    throw new TypeError('Client key: ipv6Prefix must be a whole number from 48 to 64');
  }
  return (source) => {
    const ip = read(source);
    return ip ? networkKey(ip, ipv6Prefix) : UNKNOWN;
  };
}
