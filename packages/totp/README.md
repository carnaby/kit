# @carnaby/totp

Two-factor authentication with time-based one-time passwords (TOTP, RFC 6238), as authenticator apps use them, and
recovery codes. No dependencies: it runs on `node:crypto`. It does not touch your database, cache or routes; you plug
it into them.

- Codes are SHA1, 6 digits, 30 seconds, and one step either side of the current one is accepted (the parameters of
  Google Authenticator, 1Password, Aegis and the like).
- `verifyTotpOnce` accepts each time step at most once, so a code cannot be replayed, through a small store you
  provide (Redis, a database, or memory).
- Recovery codes have 80 random bits; only their hashes are stored, and they are matched in constant time.

Node 24 or newer, ESM only.

```sh
npm install @carnaby/totp
```

## Setting up two-factor authentication

1. Generate a secret and store it **sealed**, with two-factor authentication still off. The secret is as sensitive as
   a password: whoever reads it can make codes. [`@carnaby/vault`](https://github.com/carnaby/kit/tree/main/packages/vault)
   seals a single value into one text column (`sealValue`, see its README).
2. Show the secret as a QR code made from `totpUri`, and as text for typing.
3. Ask for a code, check it with `verifyTotpOnce`, and only then turn two-factor authentication on, with a
   conditional `UPDATE` (`... WHERE totp_enabled = false AND totp_secret = $stored`), so a second setup that ran
   meanwhile does not get enabled with the wrong secret.

```ts
import { generateTotpSecret, totpUri } from '@carnaby/totp';
import { sealValue } from '@carnaby/vault';

const secret = generateTotpSecret(); // 32 base32 characters, 160 bits
const stored = sealValue(keyring, secret, { purpose: 'app-totp-v1', owner: user.id });
// UPDATE users SET totp_secret = $1 WHERE id = $2 AND totp_enabled = false
const uri = totpUri({ secret, issuer: 'Example App', account: user.email });
// Render `uri` as a QR code in your own process or in the browser. It contains the secret: never send it to a QR
// web service and never log it. The issuer must not contain ':'.
```

## Signing in

**Limit the attempts per user before every check**, of a TOTP code and of a recovery code: six digits are only a
million values. The package does not count attempts.

```ts
import { verifyTotpOnce } from '@carnaby/totp';
import { openValue } from '@carnaby/vault';

await limiter.consume(`2fa:${user.id}`); // your rate limiter; refuse when the limit is reached
const secret = openValue(keyring, user.totpSecret, { purpose: 'app-totp-v1', owner: user.id });
const code = input.code.replace(/\s/g, ''); // a code must be exactly 6 digits; strip spaces yourself
const ok = await verifyTotpOnce({ secret, code, owner: user.id, replay });
if (!ok) throw new Error('Invalid code');
```

- `verifyTotp({ secret, code, now? })` returns `{ step }` for a code of the previous, the current or the next 30-second
  step, or `null`. Anything but exactly 6 ASCII digits is `null`. All three candidates are compared in constant time.
- `verifyTotpOnce({ secret, code, owner, replay, now? })` does the same and then claims the step in `replay`, so each
  time step is accepted at most once and a code seen by someone watching over the user's shoulder cannot be used
  again. (Two neighbouring steps can share the same six digits, about once in a million; then that code is valid
  once in each step, which gives an observer no better odds than a guess.) A wrong code never reaches the store.
- **`owner` is the account's stable id**, its primary key, in one spelling: never a login name or e-mail as the user
  typed it. `User@example.com` and `user@example.com` would be two owners, and each would accept the same code once.
- A secret that is not base32 (ASCII letters in any case and the digits 2–7, then at most 6 `=` that fill the last block of 8), or has
  fewer than 16 bytes, an empty owner or one with a control character, a missing replay store, or a time outside the
  range from 0 to the largest `Date` (8.64e15 ms), is a `TypeError`, whatever the code. No error quotes a secret or a code.
- `isValidTotpSecret(secret)` tells you beforehand whether `totpCode`, `verifyTotp`, `verifyTotpOnce` and `totpUri`
  accept a secret, by exactly their rules: `true` or `false`, never a throw, for any value. Use it when you import or
  migrate stored secrets instead of your own pattern. It returns a plain `boolean` and does not narrow the type: a
  string can be `false`.
  - Pass the plain secret, not the sealed column: a sealed value is always `false`.
  - It does not normalise: a secret stored with spaces or dashes, as many apps display it, is `false`.
  - In a migration, treat `false` as "set aside and look at it", not as "delete".
  - Cap the length of input from outside yourself: a valid secret of many megabytes costs memory to decode.

### The replay store

```ts
interface ReplayStore {
  claim(key: string, ttlSeconds: number): Promise<boolean>;
}
```

`claim` must set the key only when it is absent, with an expiry, atomically, and resolve `true` only for the caller
that set it. Anything but `true` counts as "already used". The key is `totp-used:<hash of the secret>:<step>:<owner>`
and the TTL is 120 seconds (`TOTP_REPLAY_TTL_SECONDS`): a new secret starts with no used steps.

`claim` answering `false` means a **correct** code was used again. Usually that is the user: a form sent twice, a
retry after a timeout, two tabs. It can also be someone who watched the sign-in. `verifyTotpOnce` answers `null` as for
a wrong code; your adapter can log it, and alert on a pattern (repeats for one account, from another address) rather
than on a single event.

With Redis (ioredis):

```ts
import type { ReplayStore } from '@carnaby/totp';

const replay: ReplayStore = {
  async claim(key, ttlSeconds) {
    return (await redis.set(key, '1', 'EX', ttlSeconds, 'NX')) === 'OK';
  },
};
```

`memoryReplayStore()` keeps the keys in the process's memory: for tests and for an application with a single process.
Several instances of an application need a shared store.

**When the store fails, `verifyTotpOnce` fails** (the error is passed on), so sign-in with two-factor
authentication stops while the store is down. If you prefer to let users in during an outage, decide it in your
adapter, knowing that a code can then be used more than once during the outage:

```ts
const replay: ReplayStore = {
  async claim(key, ttlSeconds) {
    try {
      return (await redis.set(key, '1', 'EX', ttlSeconds, 'NX')) === 'OK';
    } catch {
      return true; // deliberate: accept without replay protection while the store is down
    }
  },
};
```

## Recovery codes

A user who loses the phone needs another way in. Generate recovery codes when two-factor authentication is turned
on, **show them once**, and store only their hashes.

```ts
import { generateRecoveryCodes, matchRecoveryCode } from '@carnaby/totp';

const { codes, hashes } = generateRecoveryCodes(); // 10 codes like 7KQ2-M9XA-0PZD-4HVT
// DELETE FROM recovery_codes WHERE user_id = $1; then INSERT one row per hash, in one transaction
```

```sql
CREATE TABLE recovery_codes (
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  hash    text NOT NULL,
  PRIMARY KEY (user_id, hash)
);
```

To sign in with a recovery code, limit the attempts first (as for TOTP), match the code, and consume it atomically:

```ts
await limiter.consume(`2fa:${user.id}`);
const rows = await query('SELECT hash FROM recovery_codes WHERE user_id = $1', [user.id]);
const hashes = rows.map((row) => row.hash);
const index = matchRecoveryCode(input.code, hashes);
if (index === null) throw new Error('Invalid code');
const used = await query('DELETE FROM recovery_codes WHERE user_id = $1 AND hash = $2 RETURNING 1', [
  user.id,
  hashes[index],
]);
if (used.length === 0) throw new Error('Invalid code'); // used meanwhile by another request
// Tell the user how many codes are left (hashes.length - 1) and offer new ones.
```

- `matchRecoveryCode(input, hashes)` accepts any case, full-width forms, whitespace, invisible characters (zero-width
  space, soft hyphen) and dashes anywhere (also the Unicode dashes a PDF or a password manager may produce), and `O`,
  `I`, `L` for `0`, `1`, `1`. Input over 256 characters is refused. It compares every valid stored hash in constant
  time and returns the index of the match, or `null`. Damaged entries never match.
- Never send a hash back to the user. Generating new codes replaces all old ones.
- `generateRecoveryCodes(count)` takes 1 to 20 (default `RECOVERY_CODE_COUNT`, 10).
- A stored hash is `rc1.<random 16-byte salt>.<SHA-256 of salt and code>`. A fast hash is enough here: unlike a
  password, 80 random bits cannot be guessed, and the salt keeps a dump of many users' hashes from being searched all
  at once.

## Tests

`totpCode({ secret, now? })` returns the code of a secret at a time, for your tests and smoke scripts. It reveals
nothing: anyone with the secret can compute it.

```ts
import { totpCode } from '@carnaby/totp';

const code = totpCode({ secret, now: Date.now() });
```

## What it does not do

- It does not limit attempts, store secrets or codes, draw QR codes, or decide when two-factor authentication is
  required: that is your application's job.
- It supports TOTP with SHA1, 6 digits and 30 seconds only: no HOTP counters, other algorithms or lengths.
- It does not protect a secret from someone who can run code in your application or read its memory.

## License

MIT
