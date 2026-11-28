import { isIP } from 'node:net';
import type { DnsResolver } from '@carnaby/safe-fetch';

/**
 * A DNS resolver for `safeFetch`'s `dnsResolver` option that answers every name with `addresses`, in this order.
 * Each answer still goes through the address checks inside the socket lookup, so an address the policy refuses
 * blocks the whole answer before any connection.
 */
export function fakeResolver(addresses: readonly string[]): DnsResolver {
  const answer = addresses.map((address) => {
    const family = isIP(address);
    if (family === 0) {
      throw new TypeError('fakeResolver takes IP addresses only');
    }
    return { address, family };
  });
  return (_hostname, _options, callback) => {
    callback(
      null,
      answer.map((entry) => ({ ...entry })),
    );
  };
}
