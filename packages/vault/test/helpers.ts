import { randomBytes } from 'node:crypto';
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { HopContext } from '@carnaby/safe-fetch';
import { Keyring, type SecretBinding, type SecretRow, type SecretStore, secretRowAad } from '../src/index.ts';

export const LABEL = 'app-secret-v1';
export const KEY_ID_LABEL = 'app-secrets-key-id';

/** The use context of a test application: passed through the resolver to the store and the audit unchanged. */
export interface TestUse {
  client: string;
  runId?: string;
  stepId?: string;
}

export function newKeyring(): Keyring {
  return new Keyring({ current: randomBytes(32), keyIdLabel: KEY_ID_LABEL });
}

export function aadFor(row: SecretRow): string {
  return secretRowAad({ label: LABEL, id: row.id, ref: row.ref, owner: row.owner, binding: row.binding });
}

let rowCounter = 0;

/** A row sealed with `keyring` under the AAD that `aadFor` rebuilds. */
export function sealRow(
  keyring: Keyring,
  input: {
    ref: string;
    binding: SecretBinding;
    value: string;
    id?: string;
    revision?: number;
    owner?: string;
  },
): SecretRow {
  rowCounter += 1;
  const id = input.id ?? `row-${rowCounter}`;
  const fields: Omit<SecretRow, 'keyId' | 'sealed'> = {
    id,
    ref: input.ref,
    revision: input.revision ?? 1,
    binding: input.binding,
    ...(input.owner === undefined ? {} : { owner: input.owner }),
  };
  const { keyId, sealed } = keyring.seal(input.value, aadFor({ ...fields, keyId: '', sealed: '' }));
  return { ...fields, keyId, sealed };
}

export interface MemoryStore extends SecretStore<TestUse> {
  enabled: boolean;
  rows: Map<string, SecretRow>;
  /** Every `recordUse` call, in order. */
  uses: Array<{ row: SecretRow; use: TestUse }>;
}

/** An in-memory store keyed by `ref`. */
export function memoryStore(rows: readonly SecretRow[] = []): MemoryStore {
  return {
    enabled: true,
    rows: new Map(rows.map((row) => [row.ref, row])),
    uses: [],
    async get(ref) {
      return this.rows.get(ref) ?? null;
    },
    async recordUse(row, use) {
      this.uses.push({ row, use });
    },
  };
}

/** An audit sink that records every denial. */
export function memoryAudit() {
  const denied: Array<{ row: SecretRow; target: string; use: TestUse }> = [];
  return {
    denied,
    async useDenied(row: SecretRow, target: string, use: TestUse) {
      denied.push({ row, target, use });
    },
  };
}

export interface RecordedRequest {
  url: string;
  headers: IncomingHttpHeaders;
}

export interface TestServer {
  origin: string;
  requests: RecordedRequest[];
  close(): Promise<void>;
}

/** A plain http server on 127.0.0.1 that records every request. */
export async function startServer(
  handler: (req: IncomingMessage, res: ServerResponse, origin: string) => void,
): Promise<TestServer> {
  const requests: RecordedRequest[] = [];
  let origin = '';
  const server = createServer((req, res) => {
    requests.push({ url: req.url ?? '', headers: req.headers });
    handler(req, res, origin);
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address() as AddressInfo;
  origin = `http://127.0.0.1:${port}`;
  return {
    origin,
    requests,
    close: () =>
      new Promise<void>((done) => {
        server.closeAllConnections();
        server.close(() => done());
      }),
  };
}

/** A hop context for calling a provider or guard directly: the redactor changes nothing unless one is given. */
export function hopAt(index: number, redact: (text: string) => string = (text) => text): HopContext {
  return { index, redact };
}
