/**
 * The connection side of a hop: the socket's DNS lookup that enforces the hop's mode on the addresses actually
 * connected to, and the undici agents that use it. Internal: nothing here is reachable from the public types.
 */
import { lookup as dnsLookup } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { Agent, type Dispatcher } from 'undici';
import { isMetadataAddress, isPrivateAddress } from './addresses.ts';
import { UNSUPPORTED_ENCODING_CODE } from './errors.ts';
import type { HopMode } from './hop.ts';
import type { PrivateHosts } from './private-hosts.ts';
import type { DnsResolver } from './types.ts';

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

/** Statuses whose response has no body, as undici's fetch decides before it decodes one. */
const NO_BODY_STATUSES = new Set([101, 204, 205, 304]);

/** Whether a response that fetch would decode names `deflate` among its content codings (case-insensitive). */
function decodesDeflate(method: string, statusCode: number, headers: Record<string, unknown>): boolean {
  if (method === 'HEAD' || method === 'CONNECT' || NO_BODY_STATUSES.has(statusCode)) return false;
  const raw = headers['content-encoding'];
  const value = Array.isArray(raw) ? raw.join(',') : typeof raw === 'string' ? raw : '';
  return value
    .toLowerCase()
    .split(',')
    .some((coding) => coding.trim() === 'deflate');
}

/**
 * Passes every event on to the handler, except a response whose body fetch would inflate: undici's inflate stream
 * pushes its output without backpressure and keeps inflating after a cancel, so a small deflate body can take
 * hundreds of megabytes whatever the caller's limit. Such a response is aborted at its headers, before any of its
 * body is decoded.
 */
class RefuseDeflate implements Dispatcher.DispatchHandler {
  readonly #handler: Dispatcher.DispatchHandler;
  readonly #method: string;

  constructor(handler: Dispatcher.DispatchHandler, method: string) {
    this.#handler = handler;
    this.#method = method.toUpperCase();
  }

  onRequestStart(controller: Dispatcher.DispatchController, context: unknown): void {
    this.#handler.onRequestStart?.(controller, context);
  }

  onRequestUpgrade(
    ...args: Parameters<NonNullable<Dispatcher.DispatchHandler['onRequestUpgrade']>>
  ): unknown {
    return this.#handler.onRequestUpgrade?.(...args);
  }

  onResponseStarted(): void {
    this.#handler.onResponseStarted?.();
  }

  onResponseStart(
    controller: Dispatcher.DispatchController,
    statusCode: number,
    headers: Parameters<NonNullable<Dispatcher.DispatchHandler['onResponseStart']>>[2],
    statusMessage?: string,
  ): void {
    if (statusCode >= 200 && decodesDeflate(this.#method, statusCode, headers)) {
      controller.abort(
        Object.assign(new Error('Refused content encoding'), { code: UNSUPPORTED_ENCODING_CODE }),
      );
      return;
    }
    this.#handler.onResponseStart?.(controller, statusCode, headers, statusMessage);
  }

  onResponseData(controller: Dispatcher.DispatchController, chunk: Buffer): void {
    this.#handler.onResponseData?.(controller, chunk);
  }

  onResponseEnd(...args: Parameters<NonNullable<Dispatcher.DispatchHandler['onResponseEnd']>>): void {
    this.#handler.onResponseEnd?.(...args);
  }

  onResponseError(controller: Dispatcher.DispatchController, error: Error): void {
    this.#handler.onResponseError?.(controller, error);
  }

  onBodySent(chunk: Buffer): void {
    this.#handler.onBodySent?.(chunk);
  }

  onRequestSent(): void {
    this.#handler.onRequestSent?.();
  }
}

const refuseDeflate: Dispatcher.DispatcherComposeInterceptor = (dispatch) => (options, handler) =>
  dispatch(options, new RefuseDeflate(handler, options.method ?? 'GET'));

/** The agents of one DNS source: one per mode for each policy object, and one per mode for no policy at all. */
interface AgentSlots {
  byPolicy: WeakMap<PrivateHosts, Map<HopMode, Dispatcher>>;
  withoutPolicy: Map<HopMode, Dispatcher>;
}

const newSlots = (): AgentSlots => ({ byPolicy: new WeakMap(), withoutPolicy: new Map() });

const systemSlots = newSlots();
/** One set of slots per injected resolver (tests), so a fake DNS answer never reaches an agent of the real one. */
const resolverSlots = new WeakMap<DnsResolver, AgentSlots>();

/**
 * The agent for one hop: it connects through `guardedLookup` with exactly this mode, policy and resolver. Agents are
 * kept per policy object, so two policies in one process never share a connection or a lookup, and a policy that is
 * no longer referenced takes its agents with it. Every agent refuses a deflate-encoded response (`RefuseDeflate`).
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
    agent = new Agent({ connect: { lookup: guardedLookup(mode, privateHosts, resolve) } }).compose(
      refuseDeflate,
    );
    modes.set(mode, agent);
  }
  return agent;
}
