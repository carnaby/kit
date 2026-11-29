/**
 * The checks on one hop of a request: its URL before any connection and the mode that says which addresses it may
 * connect to. The socket's DNS lookup that enforces that mode lives in `dispatcher.ts`.
 */
import { isIP } from 'node:net';
import { isPrivateAddress } from './addresses.ts';
import {
  BLOCKED_ADDRESS_MESSAGE,
  PLAIN_HTTP_MESSAGE,
  PORT_MESSAGE,
  SafeFetchError,
  type SafeFetchErrorCode,
  type SafeFetchErrorReason,
} from './errors.ts';
import type { PrivateHosts } from './private-hosts.ts';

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
  plainHttp: PLAIN_HTTP_MESSAGE,
  port: PORT_MESSAGE,
  blocked: BLOCKED_ADDRESS_MESSAGE,
  badRedirect: 'Invalid redirect location',
  downgrade: 'Redirect from https:// to http:// was stopped',
} as const;

function refuse(
  code: SafeFetchErrorCode,
  message: string,
  hop: number,
  extra: { host?: string; reason?: SafeFetchErrorReason } = {},
): SafeFetchError {
  return new SafeFetchError(code, message, { hop, phase: 'url', ...extra });
}

/**
 * The checks on a URL before any connection, and the mode of its hop. An IP literal is decided here, including the
 * port of an address entry (no DNS lookup happens for it); a name is decided by the lookup (`guardedLookup`), except
 * for the port of a `name:port` entry, which the lookup cannot see.
 */
export function checkHop(raw: string | URL, privateHosts: PrivateHosts | null, index: number): Hop {
  let url: URL;
  try {
    url = new URL(String(raw));
  } catch {
    throw refuse('invalid_url', MESSAGES.invalid, index, { reason: 'malformed' });
  }
  const plain = url.protocol === 'http:';
  if (url.protocol !== 'https:' && !plain)
    throw refuse('invalid_url', MESSAGES.scheme, index, { reason: 'scheme' });
  const host = url.hostname.replace(/^\[|\]$/g, '');
  // Before the credentials check, so a public instance answers every plain http:// URL the same way.
  if (!privateHosts && plain) throw refuse('plain_http_not_allowed', MESSAGES.plainHttp, index, { host });
  if (url.username || url.password)
    throw refuse('invalid_url', MESSAGES.credentials, index, { reason: 'credentials' });
  const port = url.port === '' ? (plain ? 80 : 443) : Number(url.port);
  const otherPort = port !== 443;
  const literal = isIP(host) !== 0;
  const hop = (mode: HopMode): Hop => ({ url, mode, index });

  if (!privateHosts) {
    if (otherPort) throw refuse('port_not_allowed', MESSAGES.port, index, { host });
    if (literal && isPrivateAddress(host)) throw refuse('blocked_address', MESSAGES.blocked, index, { host });
    return hop('public');
  }
  if (literal) {
    if (privateHosts.listsHost(host, port)) return hop('lan');
    if (isPrivateAddress(host)) throw refuse('blocked_address', MESSAGES.blocked, index, { host });
    if (plain) throw refuse('plain_http_not_allowed', MESSAGES.plainHttp, index, { host });
    if (otherPort) throw refuse('port_not_allowed', MESSAGES.port, index, { host });
    return hop('public');
  }
  // A name listed without a port, or not by name at all, is left to the lookup. A `name:port` entry is enforced
  // here, since the lookup cannot see the port, and opens https on that port to public addresses too; plain http
  // stays on the list's addresses.
  const ports = privateHosts.namePorts(host);
  if (ports === null || ports === 'any') return hop(plain || otherPort ? 'lan' : 'mixed');
  if (!ports.includes(port)) throw refuse('port_not_allowed', MESSAGES.port, index, { host });
  return hop(plain ? 'lan' : 'mixed');
}

/** The answer of `checkUrl`: the URL passes, or the error `safeFetch` would throw for it before connecting. */
export type CheckUrlResult = { ok: true } | { ok: false; error: SafeFetchError };

/**
 * The checks `safeFetch` makes on a URL before it connects (scheme, credentials, plain http, port, address
 * literals), without a request and without DNS. It never throws: anything that is not a usable URL is `invalid_url`.
 * A name that resolves to a forbidden address is still refused at connection time, so `ok` is not a promise.
 */
export function checkUrl(url: string | URL, privateHosts: PrivateHosts | null): CheckUrlResult {
  try {
    checkHop(url, privateHosts, 0);
    return { ok: true };
  } catch (error) {
    if (error instanceof SafeFetchError) return { ok: false, error };
    return { ok: false, error: refuse('invalid_url', MESSAGES.invalid, 0, { reason: 'malformed' }) };
  }
}

/** The next hop of a redirect: never from https:// down to http://, then the same checks as the first hop. */
export function redirectTarget(from: Hop, location: string, privateHosts: PrivateHosts | null): Hop {
  const index = from.index + 1;
  let target: URL;
  try {
    target = new URL(location, from.url);
  } catch {
    throw refuse('redirect_rejected', MESSAGES.badRedirect, index, { reason: 'bad_location' });
  }
  if (from.url.protocol === 'https:' && target.protocol === 'http:')
    throw refuse('redirect_rejected', MESSAGES.downgrade, index, { reason: 'downgrade' });
  return checkHop(target, privateHosts, index);
}
