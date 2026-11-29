# @carnaby/vault

Encrypted secrets that are bound to the target they may be sent to. A stored API key can only travel to the origin
and path it was created for, so a redirect, a confused request or a prompt-injected agent cannot send it anywhere
else.

- A value is write-only: nothing in the package hands a stored value back to a user interface. It is decrypted at the
  moment of use, from the very row whose binding was just checked, and never cached.
- The binding (where it may go, and how it is attached) is immutable. It is part of the encryption's associated data
  (AAD), so a row copied to another id, reference, owner or binding no longer opens.
- Every use is checked on every hop of a request, redirects included, through
  [`@carnaby/safe-fetch`](https://github.com/carnaby/kit/tree/main/packages/safe-fetch).
- Every decrypted value joins a process-wide set that `sanitize` removes from logs and error texts.

The package is storage-agnostic: you implement a small `SecretStore` over your own table. Node 24 or newer, ESM only.
Values are sealed with AES-256-GCM.

```sh
npm install @carnaby/vault @carnaby/safe-fetch
```

## Entry points

| Import                   | Runs in           | Contains                                                                            |
| ------------------------ | ----------------- | ----------------------------------------------------------------------------------- |
| `@carnaby/vault`         | Node              | Everything below, and the binding module re-exported.                               |
| `@carnaby/vault/binding` | Node and browsers | Binding parsing and checks, value and name validation. No imports, no Node APIs.    |
| `@carnaby/vault/testing` | Node, in tests    | A canary value with a leak check, a fake server, a fake DNS resolver, an AAD check. |

## Keys

Generate a key: 32 random bytes, base64 encoded.

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

`keyringFromEnv` reads the current key and the previous keys (comma-separated), and returns `null` when there is no
current key. That means the vault is off: a `SecretResolver` given `null` refuses every use with
`SecretsDisabledError`, so an application without a key still starts. A malformed key throws a
`SecretsKeyConfigError` that names the variable, never the key.

```ts
import { keyringFromEnv } from '@carnaby/vault';

const keyring = keyringFromEnv({
  current: process.env.APP_SECRETS_KEY,
  previous: process.env.APP_SECRETS_KEY_PREVIOUS,
  envName: 'APP_SECRETS_KEY',
  keyIdLabel: 'app-secrets-key-id',
});
console.log(keyring === null ? 'vault is off' : `current key ${keyring.currentKeyId}`);
```

`keyIdLabel` names the key in your database (`key_id` is the first 16 hex digits of a hash of the label and the
key). Keep the label stable: the label itself is not stored, but the key id derived from it is, with every row.

## The stored row and its AAD

`secretRowAad` builds the AAD of a row. The fields are joined with a newline, in this order:

```
label, id, [owner], ref, kind, origin, pathPrefix, placement, paramName, smtpHost, smtpPort, smtpUser
```

`owner` is present only when you pass one (a table that holds secrets of several users). The fields of the other
binding kind are empty strings. A field with a control character or a lone surrogate is refused with a `TypeError`,
so no value can shift into its neighbour. `label` is your application's domain label: choose it once and never
change it, because every sealed value depends on it.

```ts
import { Keyring, type SecretRow, secretRowAad } from '@carnaby/vault';
import { randomBytes } from 'node:crypto';

const LABEL = 'app-secret-v1';
const keyring = new Keyring({ current: randomBytes(32), keyIdLabel: 'app-secrets-key-id' });

// The AAD a row is sealed and opened with. Pass it to the resolver as `aadFor`.
export const aadFor = (row: SecretRow): string =>
  secretRowAad({ label: LABEL, id: row.id, ref: row.ref, owner: row.owner, binding: row.binding });

// Creating a secret: validate the input, seal the value, store `keyId` and `sealed`.
const binding = {
  kind: 'http',
  origin: 'https://api.example.com',
  pathPrefix: '/v1/',
  placement: 'bearer',
  paramName: null,
} as const;
const aad = secretRowAad({ label: LABEL, id: 'sec_1', ref: 'example-api', binding });
const { keyId, sealed } = keyring.seal('a-long-api-token', aad);
console.log(keyId, sealed.startsWith('v2.'));
```

### Creating a binding

The binding module checks what a user typed. `parseHttpBindingUrl` returns the origin and a path prefix ending in `/`,
and refuses a URL with credentials, a query, a fragment, a path a server could read differently, or plain `http://`
(unless you allow that host in `allowPlainHttp`). `secretParamIssue` and `secretValueIssue` return a code, never the
value. An HTTP value needs at least 8 characters (`SECRET_VALUE_MIN_HTTP`); an SMTP password has to be non-empty, at most 4096 characters, and free of control characters.

```ts
import {
  type HttpSecretBinding,
  parseHttpBindingUrl,
  SecretBindingInputError,
  secretParamIssue,
  secretValueIssue,
} from '@carnaby/vault';

export function newHttpBinding(
  address: string,
  placement: 'bearer' | 'header' | 'query',
  paramName: string | null,
  value: string,
): HttpSecretBinding {
  const { origin, pathPrefix } = parseHttpBindingUrl(address); // throws SecretBindingInputError
  const paramIssue = secretParamIssue(placement, paramName);
  if (paramIssue) throw new Error(`Invalid parameter name: ${paramIssue}`);
  const valueIssue = secretValueIssue(value, { kind: 'http', placement });
  if (valueIssue) throw new Error(`Invalid value: ${valueIssue}`);
  return { kind: 'http', origin, pathPrefix, placement, paramName };
}

try {
  newHttpBinding('https://api.example.com/v1/orders', 'header', 'X-Api-Key', 'a-long-api-token');
} catch (error) {
  if (error instanceof SecretBindingInputError) console.log(error.code);
}
```

An SMTP secret is bound with `{ kind: 'smtp', host, port, user }` and checked with `smtpBindingMatches`.

## Storage

You provide the table and the `SecretStore`. Sample tables, with one `CHECK` per kind that keeps the binding
columns consistent with `kind`:

### PostgreSQL

```sql
CREATE TABLE secrets (
  id          text PRIMARY KEY,
  ref         text NOT NULL,
  revision    integer NOT NULL DEFAULT 1,
  kind        text NOT NULL CHECK (kind IN ('http', 'smtp')),
  origin      text,
  path_prefix text,
  placement   text CHECK (placement IN ('bearer', 'header', 'query')),
  param_name  text,
  smtp_host   text,
  smtp_port   integer,
  smtp_user   text,
  key_id      text NOT NULL,
  sealed      text NOT NULL,
  CONSTRAINT secrets_http_fields CHECK (
    kind <> 'http' OR (
      origin IS NOT NULL AND path_prefix IS NOT NULL AND placement IS NOT NULL
      AND ((placement = 'bearer' AND param_name IS NULL) OR (placement <> 'bearer' AND param_name IS NOT NULL))
      AND smtp_host IS NULL AND smtp_port IS NULL AND smtp_user IS NULL)
  ),
  CONSTRAINT secrets_smtp_fields CHECK (
    kind <> 'smtp' OR (
      smtp_host IS NOT NULL AND smtp_port IS NOT NULL AND smtp_user IS NOT NULL
      AND origin IS NULL AND path_prefix IS NULL AND placement IS NULL AND param_name IS NULL)
  ),
  CONSTRAINT secrets_ref_unique UNIQUE (ref)
);
```

### SQLite

```sql
CREATE TABLE secrets (
  id          TEXT PRIMARY KEY,
  ref         TEXT NOT NULL,
  revision    INTEGER NOT NULL DEFAULT 1,
  kind        TEXT NOT NULL CHECK (kind IN ('http', 'smtp')),
  origin      TEXT,
  path_prefix TEXT,
  placement   TEXT CHECK (placement IN ('bearer', 'header', 'query')),
  param_name  TEXT,
  smtp_host   TEXT,
  smtp_port   INTEGER,
  smtp_user   TEXT,
  key_id      TEXT NOT NULL,
  sealed      TEXT NOT NULL,
  CHECK (
    kind <> 'http' OR (
      origin IS NOT NULL AND path_prefix IS NOT NULL AND placement IS NOT NULL
      AND ((placement = 'bearer' AND param_name IS NULL) OR (placement <> 'bearer' AND param_name IS NOT NULL))
      AND smtp_host IS NULL AND smtp_port IS NULL AND smtp_user IS NULL)
  ),
  CHECK (
    kind <> 'smtp' OR (
      smtp_host IS NOT NULL AND smtp_port IS NOT NULL AND smtp_user IS NOT NULL
      AND origin IS NULL AND path_prefix IS NULL AND placement IS NULL AND param_name IS NULL)
  ),
  UNIQUE (ref)
);
```

If one table holds the secrets of several users, add an `owner` column (`NOT NULL`), pass it into `secretRowAad`, return
it as `SecretRow.owner`, and make the reference unique per owner: replace `UNIQUE (ref)` with `UNIQUE (owner, ref)`.
Scoping reads to the right owner is the store's job: `get(ref)` must only find that user's rows.

The binding columns are never updated after creation. Changing one would make the stored value unreadable anyway,
because they are part of the AAD; to move a secret to another target, create a new one.

### The `SecretStore`

```ts
import { type HttpSecretBinding, type SecretBinding, type SecretRow, type SecretStore } from '@carnaby/vault';

type Query = (sql: string, params: unknown[]) => Promise<Record<string, unknown>[]>;

/** Who uses a secret and for what: the vault passes it through to the store and the audit sink unchanged. */
export interface Use {
  userId: string;
  purpose: string;
}

function bindingOf(r: Record<string, unknown>): SecretBinding {
  if (r.kind === 'smtp') {
    return { kind: 'smtp', host: String(r.smtp_host), port: Number(r.smtp_port), user: String(r.smtp_user) };
  }
  return {
    kind: 'http',
    origin: String(r.origin),
    pathPrefix: String(r.path_prefix),
    placement: r.placement as HttpSecretBinding['placement'],
    paramName: r.param_name === null ? null : String(r.param_name),
  };
}

export function rowOf(r: Record<string, unknown>): SecretRow {
  return {
    id: String(r.id),
    ref: String(r.ref),
    revision: Number(r.revision),
    binding: bindingOf(r),
    keyId: String(r.key_id),
    sealed: String(r.sealed),
  };
}

export function secretStore(query: Query, enabled: boolean): SecretStore<Use> {
  return {
    enabled,
    async get(ref) {
      const [found] = await query('SELECT * FROM secrets WHERE ref = $1', [ref]);
      return found ? rowOf(found) : null;
    },
    async recordUse(row, use) {
      // `secret_uses` is your own audit table. Log row.id and `use`; do not write `row.sealed` anywhere.
      await query('INSERT INTO secret_uses (secret_id, user_id, purpose) VALUES ($1, $2, $3)', [
        row.id,
        use.userId,
        use.purpose,
      ]);
    },
  };
}
```

`SecretStore.recordUse` and `AuditSink.useDenied` receive the whole row. Persist its `id`, `ref` and your use context,
never `row.sealed`. `useDenied` also gets the `target` that was refused (origin and path, no query); for an SMTP secret it is `smtp://user@host:port`.
A redirect target comes from the server, which may echo a secret in it, so every value in the redaction set is
replaced in `target` (see "Redaction"), here and in `SecretBindingError`.

## Using a secret

`SecretResolver` is the only place that decrypts. `vaultHttpCredential` gives `safeFetch` a credential provider that
resolves and checks the secret on every hop, so a redirect to another target fails with a `SecretBindingError` before
anything is sent.

```ts
import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';
import { type AuditSink, keyringFromEnv, SecretResolver, vaultHttpCredential } from '@carnaby/vault';
import { aadFor } from './aad.ts';
import { secretStore, type Use } from './store.ts';

declare const query: Parameters<typeof secretStore>[0];

const keyring = keyringFromEnv({
  current: process.env.APP_SECRETS_KEY,
  previous: process.env.APP_SECRETS_KEY_PREVIOUS,
  envName: 'APP_SECRETS_KEY',
  keyIdLabel: 'app-secrets-key-id',
});

const audit: AuditSink<Use> = {
  async useDenied(row, target, use) {
    console.warn(`secret ${row.id} refused for ${target} (user ${use.userId})`);
  },
};

const resolver = new SecretResolver<Use>({
  store: secretStore(query, true),
  keyring, // null turns the vault off: every use then fails with SecretsDisabledError
  aadFor,
  audit,
});

const response = await safeFetch(
  'https://api.example.com/v1/orders',
  { method: 'GET' },
  {
    privateHosts: parsePrivateHosts(process.env.ALLOW_PRIVATE_HOSTS),
    credentials: [
      vaultHttpCredential({ resolver, ref: 'example-api', use: { userId: 'u1', purpose: 'list orders' } }),
    ],
  },
);
console.log(response.status);
```

Related helpers:

- `vaultBindingGuard({ resolver, ref, use })` is a `beforeHop` guard for a client that attaches the key itself (an SDK):
  it checks the binding on every hop and records the use, without decrypting.
- `staticHttpCredential({ ref, value, binding })` binds a value that lives outside the vault (an environment variable)
  the same way.
- `resolver.resolveForSmtp(ref, { host, port, user }, use)` returns an SMTP password for a matching server and user.
- `resolver.getVersion(ref)` returns `{ id, revision, binding }` without decrypting.
- `isSecretError(error)` recognises the four secret errors (`SECRET_NOT_FOUND`, `SECRET_UNREADABLE`,
  `SECRET_BINDING_MISMATCH`, `SECRETS_DISABLED`) by their `code`, which survives a bundler that duplicates the classes.
  A `SecretBindingError` names the `target` without a query and what the secret `allowed`.

### Redaction

Every value the resolver decrypts, and every value `staticHttpCredential` sends, is added to a process-wide set (values
shorter than 4 characters are skipped). `sanitize(text)` replaces them in every spelling `safeFetch` knows, so it can be
applied to log lines and error messages. The set is never emptied, also after a secret is replaced.

## Rotating the key

Set the new key as the current one and move the old key to the previous ones; reads use whichever key a row names. Then
reseal the rows. `rekeyRows` is pure: it opens each row sealed under an older key and seals it again with the current key,
under the same AAD. It returns what to write back and the rows it could not reseal, each with its `keyId` and a
`reason`: `unknown_key` (the key is not configured), `not_openable` (damaged ciphertext or a changed AAD) or `bad_row`
(`aadFor` threw, so the row is malformed).

Do the read and the write in **one transaction**, and lock the rows you read (`SELECT ... FOR UPDATE` on PostgreSQL; on SQLite start the transaction with `BEGIN IMMEDIATE`), so
a secret replaced meanwhile is not overwritten with a stale value.

```ts
import { type Keyring, type RekeyResult, rekeyRows, type SecretRow } from '@carnaby/vault';
import { aadFor } from './aad.ts';
import { rowOf } from './store.ts';

interface Tx {
  query(sql: string, params?: unknown[]): Promise<Record<string, unknown>[]>;
}
declare function transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
declare const keyring: Keyring;

export async function rotate(): Promise<RekeyResult['unreadable']> {
  return transaction(async (tx) => {
    const found = await tx.query('SELECT * FROM secrets WHERE key_id <> $1 FOR UPDATE', [
      keyring.currentKeyId,
    ]);
    const rows: SecretRow[] = found.map(rowOf);
    const { updated, unreadable } = rekeyRows(rows, keyring, aadFor);
    for (const { id, keyId, sealed } of updated) {
      await tx.query('UPDATE secrets SET key_id = $1, sealed = $2 WHERE id = $3', [keyId, sealed, id]);
    }
    return unreadable; // decide what to do: these rows keep their old ciphertext
  });
}
```

When no row names the old key any more, remove it from the previous keys.

## In the browser

`@carnaby/vault/binding` has no imports and no Node APIs, so a form can run the same checks as the server: parse the
address, validate the header or query parameter name, validate the value, and show `describeSecretBinding` before the
user saves. The server must still check again; the browser copy is for fast feedback.

```ts
import {
  describeSecretBinding,
  parseHttpBindingUrl,
  SecretBindingInputError,
  secretParamIssue,
  secretValueIssue,
} from '@carnaby/vault/binding';

export function preview(address: string, header: string, value: string): string {
  try {
    const { origin, pathPrefix } = parseHttpBindingUrl(address);
    const issue =
      secretParamIssue('header', header) ?? secretValueIssue(value, { kind: 'http', placement: 'header' });
    if (issue) return issue;
    return describeSecretBinding({
      kind: 'http',
      origin,
      pathPrefix,
      placement: 'header',
      paramName: header,
    });
  } catch (error) {
    return error instanceof SecretBindingInputError ? error.code : 'invalid';
  }
}
```

## Testing

`@carnaby/vault/testing` has helpers for tests that prove a secret stays where it belongs. They need no test
framework: a failed check throws a plain `Error`, and none of its messages repeat the secret.

- `createCanary(prefix?)`: a unique value to use as a secret. `assertAbsent(...outputs)` throws when the value is
  found in any output (strings, headers, requests, responses, errors and their causes, objects, URLs) in its plain,
  JSON-escaped, URL-encoded and base64 spellings.
- `startFakeServer(handler?)`: a plain http server on `127.0.0.1` that records every request. Reach it with
  `parsePrivateHosts('127.0.0.1')`.
- `fakeResolver(addresses)`: a DNS resolver for `safeFetch`'s `dnsResolver` option that answers every name with the
  given addresses. The address checks still apply.
- `assertAadBound(keyring, plaintext, aad, otherAads)`: a sealed value opens under its own AAD and under none of the
  others (another id, reference, owner or binding field).

```ts
import { randomBytes } from 'node:crypto';
import { parsePrivateHosts, SafeFetchError, safeFetch } from '@carnaby/safe-fetch';
import {
  Keyring,
  parseHttpBindingUrl,
  SecretBindingError,
  SecretResolver,
  type SecretRow,
  type SecretStore,
  secretRowAad,
  vaultHttpCredential,
} from '@carnaby/vault';
import { assertAadBound, createCanary, fakeResolver, startFakeServer } from '@carnaby/vault/testing';

const keyring = new Keyring({ current: randomBytes(32), keyIdLabel: 'test-key-id' });
const aadFor = (row: SecretRow): string =>
  secretRowAad({ label: 'test-secret-v1', id: row.id, ref: row.ref, binding: row.binding });

const canary = createCanary();
const target = await startFakeServer();
const other = await startFakeServer();
const local = parsePrivateHosts('127.0.0.1');

const { origin, pathPrefix } = parseHttpBindingUrl(target.origin, { allowPlainHttp: () => true });
const row: SecretRow = {
  id: 'row-1',
  ref: 'api',
  revision: 1,
  binding: { kind: 'http', origin, pathPrefix, placement: 'bearer', paramName: null },
  keyId: '',
  sealed: '',
};
Object.assign(row, keyring.seal(canary.value, aadFor(row)));

const store: SecretStore<null> = { enabled: true, get: async () => row, recordUse: async () => {} };
const resolver = new SecretResolver<null>({ store, keyring, aadFor });
const credential = vaultHttpCredential({ resolver, ref: 'api', use: null });

// It arrives at its own target...
await safeFetch(`${target.origin}/`, undefined, { privateHosts: local, credentials: [credential] });
// ...and never at another one, whatever the error says.
const refused = await safeFetch(`${other.origin}/`, undefined, {
  privateHosts: local,
  credentials: [credential],
}).catch((error: unknown) => error);
console.log(refused instanceof SecretBindingError, other.requests.length === 0);
canary.assertAbsent(refused, other.requests);

// A DNS answer that points into a private network is refused before any connection.
const blocked = await safeFetch('https://api.example.com/', undefined, {
  privateHosts: null,
  dnsResolver: fakeResolver(['10.0.0.5']),
}).catch((error: unknown) => error);
console.log(blocked instanceof SafeFetchError && blocked.code === 'blocked_address');

assertAadBound(keyring, canary.value, aadFor(row), [
  aadFor({ ...row, id: 'row-2' }),
  aadFor({ ...row, ref: 'other' }),
]);
await target.close();
await other.close();
```

### Contributing

`pnpm test` runs every test of the repository. The tests start servers on `127.0.0.1`. The TLS key and certificate in
`packages/vault/test/fixtures/` are committed on purpose: they are a throwaway pair for `CN=127.0.0.1`. The file
`sealed-v2.json` there holds two random test keys as well. All of it is test-only and protects nothing.

## What it does not do

- It does not decide who may create or use a secret. That is your application's authorization, and the `use` context
  you pass in.
- It does not hide a value from someone who can run code with the application's key, or read its memory.
- Redaction catches the spellings it knows; a partial or transformed echo of a secret is not caught.
- It is not a key management service: the key lives in your environment, and rotating it is your procedure.

## License

MIT
