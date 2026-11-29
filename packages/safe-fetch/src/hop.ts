/**
 * The checks on one hop of a request: its URL before any connection, the mode that says which addresses it may
 * connect to, and the socket's DNS lookup that enforces that mode on the addresses actually connected to.
 */
import { lookup as dnsLookup } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { Agent, type Dispatcher } from 'undici';
import { isMetadataAddress, isPrivateAddress } from './addresses.ts';
import {
  BLOCKED_ADDRESS_MESSAGE,
  PLAIN_HTTP_MESSAGE,
  PORT_MESSAGE,
  SafeFetchError,
  type SafeFetchErrorCode,
  type SafeFetchErrorReason,
} from './errors.ts';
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
  // `allowsAddress` refuses it too; this check stays as defence in depth.
  if (isIP(hostname.replace(/^\[|\]$/g, '')) === 0 && isMetadataAddress(ip)) return false;
  if (privateHosts.allowsAddress(hostname, ip)) return true;
  return mode === 'mixed' && !isPrivateAddress(ip);
}

/**
 * The socket's DNS lookup with the address check inside, so the IP that is validated is exactly the IP that is
 * connected to (no DNS-rebinding window). One disallowed address, or none at all, blocks the whole answer with an
 * error whose code is `EBLOCKED`; its `onlyPublic` says the answer was non-empty and every refused address public,
 * so what kept it out was the hop's mode (plain http or another port), not the address.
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
      const refused = addresses.filter((a) => !addressAllowed(mode, privateHosts, hostname, a.address));
      if (!first || refused.length > 0) {
        const onlyPublic = refused.length > 0 && refused.every((a) => !isPrivateAddress(a.address));
        return callback(Object.assign(new Error('Blocked address'), { code: 'EBLOCKED', onlyPublic }), '', 0);
      }
      if (options.all) return callback(null, addresses);
      callback(null, first.address, first.family);
    });
  };
}

/** The agents of one DNS source: one per mode for each policy object, and one per mode for no policy at all. */
interface AgentSlots {
  byPolicy: WeakMap<PrivateHosts, Map<HopMode, Agent>>;
  withoutPolicy: Map<HopMode, Agent>;
}

const newSlots = (): AgentSlots => ({ byPolicy: new WeakMap(), withoutPolicy: new Map() });

const systemSlots = newSlots();
/** One set of slots per injected resolver (tests), so a fake DNS answer never reaches an agent of the real one. */
const resolverSlots = new WeakMap<DnsResolver, AgentSlots>();

/**
 * The agent for one hop: it connects through `guardedLookup` with exactly this mode, policy and resolver. Agents are
 * kept per policy object, so two policies in one process never share a connection or a lookup, and a policy that is
 * no longer referenced takes its agents with it.
 */
export function dispatcherFor(
  mode: HopMode,
  privateHosts: PrivateHosts | null,
  resolve?: DnsResolver,
): Dispatcher {
  let slots = systemSlots;
  if (resolve) {
    slots = resolverSlots.get(resolve) ?? newSlots();
    resolverSlots.set(resolve, slots);
  }
  let modes = slots.withoutPolicy;
  if (privateHosts) {
    modes = slots.byPolicy.get(privateHosts) ?? new Map();
    slots.byPolicy.set(privateHosts, modes);
  }
  let agent = modes.get(mode);
  if (!agent) {
    agent = new Agent({ connect: { lookup: guardedLookup(mode, privateHosts, resolve) } });
    modes.set(mode, agent);
  }
  return agent;
}
