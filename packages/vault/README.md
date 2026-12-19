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
- By default, every decrypted value joins a process-wide set that `sanitize` removes from the operator's logs
  (`rememberValues: false` turns it off). Text shown to a user is redacted per request instead; see "Redaction".

The package is storage-agnostic: you implement a small `SecretStore` over your own table. Node 24 or newer, ESM only.
Values are sealed with AES-256-GCM.

```sh
npm install @carnaby/vault @carnaby/safe-fetch
```

## Entry points

| Import                   | Runs in           | Contains                                                                            |
| ------------------------ | ----------------- | ----------------------------------------------------------------------------------- |
| `@carnaby/vault`         | Node              | Everything below, and the binding module re-exported.                               |
| `@carnaby/vault/binding` | Node and browsers | Binding parsing and checks, value and name validation, hints. No Node APIs.         |
| `@carnaby/vault/testing` | Node, in tests    | A canary value with a leak check, a fake server, a fake DNS resolver, an AAD check. |

## Keys

Generate a key: 32 random bytes, base64 encoded.

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

`keyringFromEnv` reads the current key and the previous keys (comma-separated), and returns `null` when there is no
current key. That means the vault is off: a `SecretResolver` given `null` refuses every use with
`SecretsDisabledError`, so an application without a key still starts. Previous keys without a current key are ignored
(and not even parsed): the vault stays off, so when you set only `APP_SECRETS_KEY_PREVIOUS` by mistake nothing opens.
A malformed key throws a `SecretsKeyConfigError` that names the variable, never the key.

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

**If you already store rows**: a stored field with a control character or a lone surrogate now makes `secretRowAad`
throw, so such a row can no longer be opened or resealed. The resolver answers it with `SecretUnreadableError`, and
`rekeyRows` lists it as `unreadable` with the reason `bad_row`. Reject control characters in every binding field
(reference, origin, path prefix, parameter name, SMTP host and user) when you write a row, and look for existing rows
with them before you rotate a key.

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
`secretValueIssue` returns the first problem it finds, in this order: empty, too long, too short (HTTP only), control
characters, then the HTTP-only checks (printable ASCII, a `Bearer ` prefix on a bearer value). So a short value that
also has a control character reports `value_too_short`.

The binding module has no network rules of its own. `safeFetch` also refuses some addresses that parse fine, such as a
port other than 443 or plain `http` to a name, unless the allowlist covers them. A binding that `safeFetch` would
always refuse can never be used, so on the server, after `parseHttpBindingUrl`, check the origin with `checkUrl` from
`@carnaby/safe-fetch` and do not store the binding when it fails:

```ts
import { checkUrl, parsePrivateHosts } from '@carnaby/safe-fetch';
import { parseHttpBindingUrl } from '@carnaby/vault';

const privateHosts = parsePrivateHosts(process.env.ALLOW_PRIVATE_HOSTS);

export function checkedBindingUrl(address: string): { origin: string; pathPrefix: string } {
  const { origin, pathPrefix } = parseHttpBindingUrl(address, {
    allowPlainHttp: (host, port) => privateHosts?.listsHost(host, port) ?? false,
  });
  const reachable = checkUrl(origin, privateHosts);
  if (!reachable.ok) throw new Error(`This address cannot be used: ${reachable.error.code}`);
  return { origin, pathPrefix };
}
```

`checkUrl` does no DNS, so it cannot tell where a name points; `safeFetch` decides that on every request.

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
  hint        text, -- optional: secretHint(value, …) when the value is written; see "Showing a hint"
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
  hint        TEXT, -- optional, see "Showing a hint"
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

In an application with several users, build **one store and one resolver per owner**, bound to that owner's id: the
store then cannot return another user's row whatever `ref` it is asked for. Such an application shows users only
per-request redaction (see "Redaction"); unless its own logs use `sanitize`, pass `rememberValues: false` to the
resolver, so values are not kept in memory for the life of the process.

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
never `row.sealed`. `recordUse` is called on every hop that uses the secret, so a request with two redirects inside the
binding records three uses. `useDenied` also gets the `target` that was refused (origin and path, no query); for an SMTP
secret it is `smtp://user@host:port`. A redirect target comes from the server, which may echo a secret in it, so the
target is redacted of the values this request sent (see "Redaction"), here and in `SecretBindingError`.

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
  // rememberValues: false, // keep decrypted values out of the process set (see "Redaction")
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
  it checks the binding on every hop and records the use, without decrypting. Get it from `vaultSdkCredential`, which
  pairs it with the key and its redaction (below).
- `vaultSdkCredential({ resolver, ref, use, url })` resolves the key once for `url`, the address the SDK will call (the
  binding is checked and the use recorded there), and returns `{ value, beforeHop, redactValues }`: the key for the
  SDK, the binding guard, and `[value]` for `redactValues`, so an echo of the key is redacted from the response and
  from a redirect hop's error and audit. `redactValues` only redacts; the guard is what stops a redirect to another
  target.
- `staticHttpCredential({ ref, value, binding, rememberValues? })` binds a value that lives outside the vault (an
  environment variable) the same way. `rememberValues: false` keeps the value out of the process redaction set.
- `resolver.resolveForSmtp(ref, { host, port, user }, use)` returns an SMTP password for a matching server and user.
- `resolver.getVersion(ref)` returns `{ id, revision, binding }` without decrypting.
- `isSecretError(error)` recognises the four secret errors (`SECRET_NOT_FOUND`, `SECRET_UNREADABLE`,
  `SECRET_BINDING_MISMATCH`, `SECRETS_DISABLED`) by their `code`, which survives a bundler that duplicates the classes.
  The codes are listed in `SECRET_ERROR_CODES`, and `SecretErrorCode` is their type. A `SecretBindingError` names the `target` (origin and path, without a
  query) and what the secret `allowed`, so its message tells the person who sees it where the request went: show it
  only to the person whose request it was.
- When `aadFor` throws while a secret is opened, the resolver throws a `SecretUnreadableError`, without the original
  error, which could quote the row.
- A row the store hands back in another shape than `SecretRow` promises, such as a BLOB read from a loose SQLite TEXT
  column, is unreadable too:
  - a `binding` that is `null`, has an unknown `kind` or `placement`, or a field of the wrong type: the resolver
    throws `SecretUnreadableError` before it checks the target, so such a row is never audited as a denied use;
  - a `sealed` that is not a string: `SecretUnreadableError` when the value is opened, after the target was checked
    (a wrong target is still a `SecretBindingError` and audited; `checkHttpUse`, which does not decrypt, passes);
    `rekeyRows` reports it as `not_openable`.

  `getVersion` returns the binding as the store gave it, without this check.

For an SDK that attaches its key itself, with the `resolver` from above:

```ts
import { createSafeFetch, parsePrivateHosts } from '@carnaby/safe-fetch';
import { vaultSdkCredential } from '@carnaby/vault';

const privateHosts = parsePrivateHosts(process.env.ALLOW_PRIVATE_HOSTS);
const use = { userId: 'u1', purpose: 'summarise' };
const url = 'https://api.example.com/v1/'; // the address the SDK will call

const sdk = await vaultSdkCredential({ resolver, ref: 'llm-api-key', use, url });
const fetch = createSafeFetch({ privateHosts, beforeHop: sdk.beforeHop, redactValues: sdk.redactValues });
// Give the SDK both, and set its base URL and other credentials explicitly:
// new SdkClient({ apiKey: sdk.value, fetch, baseURL: url, authToken: null })
```

Many SDKs read a base URL and an extra credential from the environment when you leave them out (for example
`<VENDOR>_BASE_URL` and `<VENDOR>_AUTH_TOKEN`). The binding still refuses to send the key anywhere else, but a base
URL from the environment then fails with a binding error that is hard to trace, and a token from the environment is
sent next to the key. Pass the base URL (the same `url` you gave `vaultSdkCredential`) and turn off every credential
you do not use, as the SDK allows (often `authToken: null`).

`resolveForHttp(ref, url, use, options)` and `checkHttpUse(ref, url, use, options)` take `ResolveOptions` as a
required fourth argument, with an optional `redact?: (text: string) => string` function. It is applied to the
`target` of a refusal, in the `SecretBindingError` and in the `useDenied` audit. Without it nothing is redacted,
because the target is then the URL your own code gave. `vaultHttpCredential`, `vaultBindingGuard` and
`staticHttpCredential` pass `HopContext.redact` of the request for you, so with them a value that an earlier hop sent
and a redirect echoed into the next target is replaced in the error and the audit. On hop 0 it changes nothing: that
URL is the one your code gave, and nothing has been sent yet. When you call the resolver directly, without a hop,
pass `{}`.

**A wrapper must pass `options` on.** The helpers accept anything with a matching `resolveForHttp` or `checkHttpUse`
(`Pick<SecretResolver<U>, …>`), and a function with fewer parameters fits there. Because `options` is required, a
wrapper that forwards only three arguments, `(ref, url, use) => resolver.resolveForHttp(ref, url, use)`, does not
compile. A wrapper that passes `{}` instead of the helper's `options` compiles, and then a redirect target that echoes
a value sent on an earlier hop reaches the `useDenied` audit unredacted (the helpers redact a `SecretBindingError` the
wrapper lets through once more, but cannot reach the audit). Declare the fourth parameter and pass it through, in both methods when you wrap the resolver
for `vaultSdkCredential`:

```ts
const wrapped: Pick<SecretResolver<Use>, 'resolveForHttp' | 'checkHttpUse'> = {
  resolveForHttp: (ref, url, use, options) => resolver.resolveForHttp(ref, url, use, options),
  checkHttpUse: (ref, url, use, options) => resolver.checkHttpUse(ref, url, use, options),
};
```

The lists of codes of the binding module are exported as arrays: `BINDING_INPUT_ISSUES` (`SecretBindingInputError`
codes), `SECRET_PARAM_ISSUES`, `SECRET_VALUE_ISSUES` and `HTTP_BINDING_MISMATCHES`, all also from
`@carnaby/vault/binding`. `SECRET_ERROR_CODES` and `REKEY_UNREADABLE_REASONS` (see "Rotating the key") come from the
main entry only.

### Redaction

There are two kinds of redaction, for two audiences.

- **Per request, for what a user can see.** Errors and audit entries of a request are redacted only of the values that
  this request sent on earlier hops (and `redactValues` of `safeFetch`); hop 0, the URL your code gave, is never
  redacted. A user of a multi-user application can send a request to an address of their choosing and read the
  error, so redacting every secret in the process there would tell them, with a `[REDACTED]`, that their guess of
  someone else's value is right.
- **Process-wide, for the operator.** By default, every value the resolver decrypts, and every value
  `staticHttpCredential` sends, is added to a process-wide set (values shorter than 4 characters are skipped).
  `sanitize(text)` replaces them in every spelling `safeFetch` knows. Use it on your own log lines only. **Never use
  `sanitize` on a text that a user of a multi-user application can see**: it is an oracle for the values of other
  users. `rememberSecretValue` and `getResolvedSecretValues` belong to the same set. It is never emptied, also after a
  secret is replaced or deleted, so every value stays in memory for the life of the process. When nothing in your
  application reads the set, turn it off: `new SecretResolver({ …, rememberValues: false })` and
  `staticHttpCredential({ …, rememberValues: false })`.
  Only `false` turns it off. With it, `sanitize` and `getResolvedSecretValues` do not know those values, so a log line
  passed through `sanitize` keeps them; per-request redaction does not use the set and works either way. The switch
  is per resolver and per `staticHttpCredential`: one left at the default keeps adding values.

In a response body, `safeFetch` redacts a body that is valid JSON token by token, whatever its `content-type` says,
so it stays valid JSON; any other body, and a JSON body whose echo spans tokens, is redacted as plain text (see "What
is redacted" in the `@carnaby/safe-fetch` README).

## Rotating the key

Set the new key as the current one and move the old key to the previous ones; reads use whichever key a row names. Then
reseal the rows. `rekeyRows` is pure: it opens each row sealed under an older key and seals it again with the current key,
under the same AAD. It returns a `RekeyResult`:

- `updated`: `{ id, fromKeyId, keyId, sealed }` for each row resealed. Write `keyId` and `sealed` back to the row with
  that `id`; `fromKeyId` is the key it had, for your log.
- `unreadable`: `{ id, keyId, reason }` for each row it could not reseal. These rows are left untouched. The reasons
  are listed in `REKEY_UNREADABLE_REASONS`.

| `reason`       | Meaning                                                            | What to do                                                                                                                                                                                |
| -------------- | ------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unknown_key`  | The row's key is not in the keyring.                               | Add that key to the previous keys. Do not remove an old key while rows still name it.                                                                                                     |
| `not_openable` | The key is known, but the value does not open.                     | The ciphertext is damaged or the AAD changed (a column, the label). Restore from a backup.                                                                                                |
| `bad_row`      | `aadFor` threw: a field has a control character or lone surrogate. | Ask the owner to create the secret again. The binding fields are part of the AAD, so editing a field gives `not_openable`; or open the row with the AAD it was sealed with and reseal it. |

One bad row never stops the others from being resealed. The `aadFor` error itself is not returned, because it may
quote the row.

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

When no row names the old key any more, and no sealed single value names it either (see "Sealing a single value":
their key id is inside the stored string, not in `key_id`), remove it from the previous keys.

## Sealing a single value

Some secrets never leave the application: a TOTP secret, a signing seed. They have no target to bind, so they are
not vault rows. `sealValue` seals such a value into **one string for one text column**, with the same `Keyring`:

```ts
import { openValue, sealValue, type SealedValueContext } from '@carnaby/vault';

const context: SealedValueContext = { purpose: 'app-totp-v1', owner: user.id };
const stored = sealValue(keyring, totpSecret, context); // sv1.<keyId>.<iv>.<tag>.<ciphertext>
const secret = openValue(keyring, stored, context);
```

- The AAD is `carnaby-vault-value-v1`, `purpose`, `owner` and `name` (empty when absent), joined with `\n`
  (`sealedValueAad`). A value copied to another user, tenant, purpose or setting no longer opens.
- Use **one `purpose` per kind of value**, that is per column (`app-totp-v1`, `app-signing-seed-v1`), and never
  change it. If one purpose served both users and tenants with numeric ids, user 5 and tenant 5 would share an AAD.
  `owner` is the user or tenant id. Use `name` when one owner has several values of the same purpose (one per
  setting). `purpose` and `name` appear in `ref` and in error messages, so put nothing private in them.
- An empty `purpose` or `owner`, a field that is not a string, has a control character or a lone surrogate, is refused
  with a `TypeError`, and so is an empty value: an empty result of `openValue` could read as "no value". No
  `TypeError` quotes the field or the value.
- The vault does not normalise the context: store and pass the owner in one spelling (a UUID in lower case, for
  example). `AB-CD` and `ab-cd` are different owners.
- `openValue` never returns a stand-in. Anything that does not open throws `SecretUnreadableError`, so a TOTP check
  that cannot read the secret fails closed instead of looking like "no second factor". The error has a `reason` and,
  when it is known, the `keyId` (not secret). Its message says what to do and never quotes the value, the stored
  string or the owner:

| `reason`       | Meaning                                                     | What to do                                                                   |
| -------------- | ----------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `malformed`    | The stored text is not a sealed value (nothing is trimmed). | A plaintext value not migrated yet, or a damaged column.                     |
| `unknown_key`  | The value names a key the keyring does not know.            | A key was removed too early: add it to the previous keys (`_PREVIOUS`).      |
| `not_openable` | The key is known, but the value does not open.              | Another context (owner, purpose, name), or changed data: treat as tampering. |

The reasons are listed in `SEALED_VALUE_UNREADABLE_REASONS`. The errors of the resolver have no `reason` and keep
their message.

- An opened value does not join the process redaction set (`sanitize`): it is never sent anywhere, so it cannot be
  echoed back. Keep it out of your logs yourself.
- `isSealedValue(text)` returns a plain `boolean` (it does not narrow the type of `text`). It is true only for the
  exact shape `sealValue` writes: canonical base64url, so every sealed value has one spelling. A plaintext value, a
  vault row (`v2.…`), a `Buffer` or anything else is false.
- **Migrating plaintext values:** in one transaction, lock the rows, skip `NULL` and empty columns (they hold no
  value), seal every other value for which `isSealedValue` is false, and write it back. After the migration, accept
  only sealed values.
- **Rotation:** `resealValue(keyring, stored, context)` returns the value sealed under the current key, or the same
  string when it already is (after checking that it opens). It fails like `openValue`, so catch the error per row: one
  damaged value must not abort the others.

```ts
import { isSecretError, type Keyring, resealValue } from '@carnaby/vault';

interface Tx {
  query(sql: string, params?: unknown[]): Promise<Record<string, unknown>[]>;
}
declare function transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
declare const keyring: Keyring;

export async function resealTotpSecrets() {
  return transaction(async (tx) => {
    const unreadable: { id: string; reason: string | undefined; keyId: string | undefined }[] = [];
    const rows = await tx.query(
      "SELECT id, totp_secret FROM users WHERE totp_secret LIKE 'sv1.%' AND totp_secret NOT LIKE $1 FOR UPDATE",
      [`sv1.${keyring.currentKeyId}.%`],
    );
    for (const row of rows) {
      const id = String(row.id);
      try {
        const sealed = resealValue(keyring, String(row.totp_secret), { purpose: 'app-totp-v1', owner: id });
        await tx.query('UPDATE users SET totp_secret = $1 WHERE id = $2', [sealed, id]);
      } catch (error) {
        // By code, not instanceof: a bundler may duplicate the classes.
        if (!isSecretError(error) || error.code !== 'SECRET_UNREADABLE') throw error;
        unreadable.push({ id, reason: error.reason, keyId: error.keyId });
      }
    }
    return unreadable; // decide what to do: these values keep their old ciphertext
  });
}
```

Before you remove an old key, check that no value still names it:
`SELECT count(*) FROM users WHERE totp_secret LIKE 'sv1.<old key id>.%'`.

- **One key for rows and values.** The same `Keyring` (one variable and its `_PREVIOUS`) may seal vault rows and
  single values. Their AADs can never be equal (a row AAD has more fields), and the formats differ (`v2.` and `sv1.`);
  still, never use `carnaby-vault-value-v1` as the `label` of your rows. A rotation then reseals both: `rekeyRows` and
  `resealValue`.

**Fail fast at startup.** Without a key, `keyringFromEnv` returns `null`. Start without it while sealed values exist,
and every user with a second factor is locked out at their next login. In production, refuse to start without the
key, also before the first value is sealed; never fall back to storing a plaintext value when the keyring is `null`.
Log a key that a stored value names but the keyring does not know, and read the key ids only from values that are
sealed (`LIKE 'sv1.%'` in SQL, or `isSealedValue`), so a plaintext value never reaches the log:

```ts
import { keyringFromEnv } from '@carnaby/vault';

const keyring = keyringFromEnv({
  current: process.env.APP_SECRETS_KEY,
  previous: process.env.APP_SECRETS_KEY_PREVIOUS,
  envName: 'APP_SECRETS_KEY',
  keyIdLabel: 'app-secrets-key-id',
});
// Your query: SELECT DISTINCT split_part(totp_secret, '.', 2) FROM users WHERE totp_secret LIKE 'sv1.%'
const keyIds = await sealedValueKeyIds();
if (!keyring && (process.env.NODE_ENV === 'production' || keyIds.length > 0)) {
  throw new Error('APP_SECRETS_KEY is not set.');
}
for (const keyId of keyIds) {
  if (keyring && !keyring.knows(keyId)) console.error(`Sealed values name the unknown key ${keyId}.`);
}
```

## Showing a hint

A settings screen may show the end of an API key, so the owner recognises which key is set, without the vault ever
handing the value back. `secretHint(value, target)` returns the last 4 characters of an HTTP secret, or `null`:

- only for `kind: 'http'`, only for a value that `secretValueIssue` accepts, and only when the value has at least 20
  characters (`SECRET_HINT_MIN_VALUE`), so at least 16 stay hidden;
- never for an SMTP password: people choose those, and part of one helps to guess it, here or where it is reused;
- never for a sealed single value (they are not shown).

The rule counts characters, not secrecy: offer a hint only for keys a service issues (random API keys), not for a
value a person composed (`user:password`) or one with a long public prefix.

Compute the hint when the value is written, from the value the user just entered, and store it next to the row
(`hint` in the sample tables). Write it on every write of the value, also when it is `null`, so a replaced value
never keeps the old hint. **Never decrypt a stored value to show a hint.** The hint is stored in plain text, so
whoever reads a database dump sees it too. `formatSecretHint(hint)` gives the text to show (`…a3f9`); it refuses
anything but 4 printable ASCII characters. The hint is not part of the AAD, so whoever can write to the table can
change it: it helps people recognise a key, it does not prove which key is stored.

## In the browser

`@carnaby/vault/binding` has no Node APIs and imports nothing outside itself, so a form can run the same checks as
the server: parse the address, validate the header or query parameter name, validate the value, and show
`describeSecretBinding` (and `formatSecretHint` of `secretHint`) before the user saves. The server must still check
again; the browser copy is for fast feedback.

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
