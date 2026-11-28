/**
 * Helpers for tests that prove a secret stays where it belongs: a canary value with a leak check, a fake server
 * that records what it receives, a fake DNS resolver for `safeFetch` and an AAD swap check. Free of any test
 * framework: a failed check throws a plain `Error`.
 */
export { assertAadBound } from './aad.ts';
export { type Canary, createCanary } from './canary.ts';
export { fakeResolver } from './fake-dns.ts';
export { type FakeServer, type RecordedRequest, startFakeServer } from './fake-server.ts';
