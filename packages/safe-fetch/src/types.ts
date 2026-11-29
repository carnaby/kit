import type { LookupAddress, LookupAllOptions } from 'node:dns';

/** Where a credential goes on the request: an `Authorization: Bearer` header, a named header or a query parameter. */
export type SecretPlacement = 'bearer' | 'header' | 'query';

/** A secret ready to attach to one hop. `paramName` names the header or query parameter; null for a bearer token. */
export interface AttachableCredential {
  placement: SecretPlacement;
  paramName: string | null;
  value: string;
}

/** What a hook knows about the hop it is called for. Each call gets its own object. */
export interface HopContext {
  /** 0 for the request's own URL, 1 for the first redirect, and so on. */
  readonly index: number;
  /**
   * Replaces in `text` the credential values sent on earlier hops of this request, plus `redactValues`, the way the
   * response is redacted. The values of this hop's own providers are not known yet. On hop 0 it returns `text`
   * unchanged: that URL is the caller's own, and nothing has been sent yet.
   */
  redact(text: string): string;
}

/**
 * Gives the credential for a hop, after that hop's URL passed every check. It throws when the URL does not match the
 * credential's binding; the error is passed to the caller unchanged and the request stops.
 */
export type CredentialProvider = (url: URL, hop: HopContext) => Promise<AttachableCredential>;

/** Called with every hop's URL after its checks and before any credential is attached; throwing stops the request. */
export type HopGuard = (url: URL, hop: HopContext) => Promise<void>;

/** DNS answers for the guarded lookup, in the shape of `dns.lookup` with `all: true`; tests pass a fake. */
export type DnsResolver = (
  hostname: string,
  options: LookupAllOptions,
  callback: (error: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void,
) => void;
