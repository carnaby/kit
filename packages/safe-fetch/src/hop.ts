/**
 * The checks on one hop of a request: its URL before any connection, the mode that says which addresses it may
 * connect to, and the socket's DNS lookup that enforces that mode on the addresses actually connected to.
 */
import { lookup as dnsLookup } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { isMetadataAddress, isPrivateAddress } from './addresses.ts';
import { SafeFetchError, type SafeFetchErrorCode } from './errors.ts';
import type { PrivateHosts } from './private-hosts.ts';
import type { DnsResolver } from './types.ts';

/**
 * How a hop may connect. public: every address public (the only mode without a list). mixed (https on 443, or on
 * the port of a `name:port` entry): each address public or allowed by the list. lan (plain http or another port):
 * each address allowed by the list, so plain http never reaches a public address the list does not cover.
 */
export type HopMode = 'public' | 'mixed' | 'lan';

/** A checked hop. `index` is 0 for the address the caller gave and counts the redirects after it. */
export interface Hop {
  url: URL;
  mode: HopMode;
  index: number;
}

const MESSAGES = {
  invalid: 'Invalid URL',
  scheme: 'Only https:// URLs are allowed',
  credentials: 'URLs with credentials are not allowed',
  plainHttp: 'Plain http:// is allowed only for listed private hosts',
  port: 'Only the default HTTPS port is allowed, other ports only for hosts listed with them',
  blocked: 'Address is in a private or local network',
  badRedirect: 'Invalid redirect location',
  downgrade: 'Redirect from https:// to http:// was stopped',
} as const;

function refuse(code: SafeFetchErrorCode, message: string, hop: number, host?: string): SafeFetchError {
  return new SafeFetchError(
    code,
    message,
    host === undefined ? { hop, phase: 'url' } : { hop, phase: 'url', host },
  );
}

/**
 * Whether a name is listed only for ports other than this one, through `name:port` entries. The lookup cannot see
 * the port, so such a name is refused here; the list's canonical entries are `name` or `name:port`.
 */
function namePorts(privateHosts: PrivateHosts, host: string): number[] {
  const name = host.replace(/\.$/, '');
  return privateHosts.entries.flatMap((entry) => {
    const match = /^([^[\]:]+):(\d+)$/.exec(entry);
    return match && match[1] === name ? [Number(match[2])] : [];
  });
}

/**
 * The checks on a URL before any connection, and the mode of its hop. An IP literal is decided here, including the
 * port of an address entry (no DNS lookup happens for it); a name is decided by the lookup (`guardedLookup`), except
 * for the port of a `name:port` entry, which the lookup cannot see.
 */
export function checkUrl(raw: string | URL, privateHosts: PrivateHosts | null, index: number): Hop {
  let url: URL;
  try {
    url = new URL(String(raw));
  } catch {
    throw refuse('invalid_url', MESSAGES.invalid, index);
  }
  const plain = url.protocol === 'http:';
  if (url.protocol !== 'https:' && !plain) throw refuse('invalid_url', MESSAGES.scheme, index);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  // Before the credentials check, so a public instance answers every plain http:// URL the same way.
  if (!privateHosts && plain) throw refuse('plain_http_not_allowed', MESSAGES.plainHttp, index, host);
  if (url.username || url.password) throw refuse('invalid_url', MESSAGES.credentials, index);
  const port = url.port === '' ? (plain ? 80 : 443) : Number(url.port);
  const otherPort = port !== 443;
  const literal = isIP(host) !== 0;
  const hop = (mode: HopMode): Hop => ({ url, mode, index });

  if (!privateHosts) {
    if (otherPort) throw refuse('port_not_allowed', MESSAGES.port, index, host);
    if (literal && isPrivateAddress(host)) throw refuse('blocked_address', MESSAGES.blocked, index, host);
    return hop('public');
  }
  if (literal) {
    if (privateHosts.listsHost(host, port)) return hop('lan');
    if (isPrivateAddress(host)) throw refuse('blocked_address', MESSAGES.blocked, index, host);
    if (plain) throw refuse('plain_http_not_allowed', MESSAGES.plainHttp, index, host);
    if (otherPort) throw refuse('port_not_allowed', MESSAGES.port, index, host);
    return hop('public');
  }
  const ports = namePorts(privateHosts, host);
  if (!privateHosts.listsHost(host, port)) {
    if (ports.length > 0) throw refuse('port_not_allowed', MESSAGES.port, index, host);
    return hop(plain || otherPort ? 'lan' : 'mixed');
  }
  // A `name:port` entry opens https on that port to public addresses too; plain http stays on the list's addresses.
  if (plain) return hop('lan');
  return hop(!otherPort || ports.includes(port) ? 'mixed' : 'lan');
}

/** The next hop of a redirect: never from https:// down to http://, then the same checks as the first hop. */
export function redirectTarget(from: Hop, location: string, privateHosts: PrivateHosts | null): Hop {
  const index = from.index + 1;
  let target: URL;
  try {
    target = new URL(location, from.url);
  } catch {
    throw refuse('redirect_rejected', MESSAGES.badRedirect, index);
  }
  if (from.url.protocol === 'https:' && target.protocol === 'http:')
    throw refuse('redirect_rejected', MESSAGES.downgrade, index);
  return checkUrl(target, privateHosts, index);
}

const systemResolver: DnsResolver = (hostname, options, callback) => dnsLookup(hostname, options, callback);

/** Whether a hop of this mode may connect to `ip`, which `hostname` resolved to. */
function addressAllowed(
  mode: HopMode,
  privateHosts: PrivateHosts | null,
  hostname: string,
  ip: string,
): boolean {
  if (mode === 'public' || !privateHosts) return !isPrivateAddress(ip);
  // A name that resolves to link-local or metadata is an attack, not a configuration; only a literal reaches them.
  if (isIP(hostname.replace(/^\[|\]$/g, '')) === 0 && isMetadataAddress(ip)) return false;
  if (privateHosts.allowsAddress(hostname, ip)) return true;
  return mode === 'mixed' && !isPrivateAddress(ip);
}

/**
 * The socket's DNS lookup with the address check inside, so the IP that is validated is exactly the IP that is
 * connected to (no DNS-rebinding window). One disallowed address, or none at all, blocks the whole answer with an
 * error whose code is `EBLOCKED`.
 */
export function guardedLookup(
  mode: HopMode,
  privateHosts: PrivateHosts | null,
  resolve: DnsResolver = systemResolver,
): LookupFunction {
  return (hostname, options, callback) => {
    resolve(hostname, { ...options, all: true }, (error, addresses) => {
      if (error) return callback(error, '', 0);
      const [first] = addresses;
      if (!first || addresses.some((a) => !addressAllowed(mode, privateHosts, hostname, a.address))) {
        return callback(Object.assign(new Error('Blocked address'), { code: 'EBLOCKED' }), '', 0);
      }
      if (options.all) return callback(null, addresses);
      callback(null, first.address, first.family);
    });
  };
}
