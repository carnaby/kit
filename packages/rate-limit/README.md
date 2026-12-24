# @carnaby/rate-limit

Limits for things an outsider can repeat: guesses of a password or a code, requests that cost you work, e-mails sent
to someone else. No dependencies and no framework; three functions that you call in the right place.

- `createClientKey` says who is asking. A client cannot choose the answer with a header, and an IPv6 subscriber with
  2^64 addresses is one client.
- `createLimiter` counts hits per key in exact sliding windows, one to four at a time.
- `createLoginGuard` protects a sign-in: failures per client and per account, counted before the check, with a queue
  for password checks. An attack on an account does not lock its owner out of the places they sign in from.

Everything is counted **in the memory of one process**. A restart forgets it, and several instances of an application
count separately.

Node 24 or newer, ESM only.

```sh
npm install @carnaby/rate-limit
```

## Who is asking

Say how requests reach your application. There is no default: a wrong guess either lets every client pick its own key
or gives all of them the same one.

```ts
import { createClientKey } from '@carnaby/rate-limit';

const clientKey = createClientKey({ proxy: { trusted: ['10.0.0.2'] } });
const client = clientKey({ remoteAddress: req.socket.remoteAddress, headers: req.headers });
// '198.51.100.9' or '2001:db8:1:2::/64'
```

| `proxy`                                                  | Use it when                                                                                   |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `'none'`                                                 | Clients connect straight to the application. Headers are never read.                          |
| `{ trusted: ['10.0.0.2'] }`                              | A reverse proxy of yours adds the client to `X-Forwarded-For`.                                |
| `{ trusted: [...], clientIpHeader: 'cf-connecting-ip' }` | The proxy overwrites a header with the one client address (a Cloudflare Tunnel, for example). |
| `{ hops: 1 }`                                            | The runtime does not show the connection's address (a Next.js route handler).                 |

- **`trusted`** takes addresses and CIDR ranges. The headers are read only when the connection comes from one of them.
  `X-Forwarded-For` is read from the right, and the first address that is not trusted is the client. **List the exact
  addresses of your proxies.** Whoever connects from a trusted range is believed: a client inside it (on your LAN, in
  another container) can name any address as its own, so it has as many keys as it likes and can use up the limit of
  somebody else.
- **`hops`** takes that entry of `X-Forwarded-For`, counted from the right: 1 behind a single proxy. **It is safe only
  if nobody can reach the application past the proxy**, because it cannot check who sent the header.
- When the address cannot be told, clients share one key: the proxy's address, or `'unknown'` when there is no usable
  address at all (a unix socket, a missing entry with `hops`). If one client's limit stops everybody, look at this
  setting first.
- Make the key **before the first `await`** of a handler. Node forgets `remoteAddress` when the client disconnects, and
  the key would be `'unknown'`.
- `ipv6Prefix` is 64. You can widen the network down to 48 for a limit on something that stays, such as new accounts.
- Pass Node's `req.headers` (lower-case names) or Fetch `Headers`. Nothing in a request makes the function throw.

## Limiting

```ts
import { createLimiter } from '@carnaby/rate-limit';

const codes = createLimiter({
  windows: [
    { max: 5, seconds: 900 },
    { max: 20, seconds: 86_400 },
  ],
});

const decision = codes.hit(`code:${email.trim().toLowerCase()}`);
if (!decision.allowed) {
  // decision.retryAfterSeconds, for a Retry-After header; decision.window, the index of the window that refused
}
```

- **Call `hit` before the work it protects.** It is synchronous, so parallel requests cannot slip past it.
- The windows slide: in no stretch of 900 seconds do more than 5 hits pass. A refused hit is not counted in any window.
- To count only failures, count first and give the hit back afterwards: `if (ok) decision.refund()`. There is no way to
  look without counting, because parallel requests would all look before any of them counted.
- Bring a key to one spelling yourself, and put the purpose into it when you share a limiter between two uses.
- `maxKeys` (10000) is how many keys are remembered at a time. When a new one needs room, the key with the fewest hits
  is forgotten. A key that is being refused never is; if all of them are, new keys are refused with `window: null`.
- **Limit the client before you limit a text the client sent**, such as an e-mail address. Otherwise one client can
  fill the memory with made-up texts.
- **What it takes to fill the memory:** `maxKeys` times the smallest `max`, within that window. With 5 hits in 15 minutes
  and 10000 keys that is 50000 requests, about 60 a second, and new clients are then refused. One IPv6 /48, which a
  single customer can have, holds 65536 client keys. A longer window keeps them out for longer: with the 20 in 24 hours
  above, 200000 requests do it for almost a day. For a strict limit per client use `ipv6Prefix: 48`, or put a
  second limiter with such a key in front, and raise `maxKeys`.

## Signing in

```ts
import { createLoginGuard } from '@carnaby/rate-limit';

const login = createLoginGuard();

if (typeof email !== 'string' || typeof password !== 'string') return badRequest();
using attempt = await login.begin({ client, account: email });
if (!attempt.allowed) return tooManyRequests(attempt.retryAfterSeconds);

const user = await findUser(email);
const right = await verifyPassword(user?.passwordHash ?? DUMMY_HASH, password);
if (!user || !right) {
  attempt.failed();
  return wrongEmailOrPassword();
}
attempt.succeeded();
```

Report one outcome; the first one counts. `using` makes an exception a failure and frees the place in the queue. Where
you cannot use it, call `attempt.failed()` in a `finally`.

| Limit                                            | In 15 minutes | In 24 hours |
| ------------------------------------------------ | ------------- | ----------- |
| Failures of one client, any account              | 5             | 20          |
| Failures of one IPv6 /48, any account            | 20            | 80          |
| Failures on one account, any client              | 20            | 100         |
| Right steps for one account from one IPv4 or /48 | 30            | no limit    |

- `client: { per15Minutes, perDay }` and `account: { ... }` can lower these numbers, never raise them. The limit of the
  /48 follows `client`; the last one is fixed.
- **Known clients.** `succeeded()` remembers the client for that account for 30 days. From there the limits of the account
  and of the /48 do not apply, so neither an attack from elsewhere nor a neighbour locks the owner out. The limit of the
  client itself always applies.
- **A success gives back only its own attempt.** Earlier failures stay, or an attacker could clear them by signing in
  to an account of their own.
- **Right steps are limited too**, or somebody with one account could keep the queue full by signing in to it over and
  over. A sign-in with a second factor is two steps, so 15 of those fit into 15 minutes. A monitor or a test that signs
  in more often should keep its session.
- **The queue.** 4 checks run at a time (`maxConcurrent`); 16 more wait for up to 10 seconds, with 8 seats of their own
  for known clients, who go first. One client has at most 2 places, running or waiting; so do all known clients of one
  account together, and the strangers of one IPv6 /48 have 4. A check without an outcome after 60 seconds is a failure.
- **`client`** is a key from `createClientKey`. A raw address works like its key with the default `ipv6Prefix`.
- **`account`** is what the user typed, or an id. Case, surrounding spaces and full-width letters make no difference.
  Texts over 512 characters all count as one account. Check that it is a string, and limit the size of the request body.
- **One account, one text.** If your lookup finds an account by more than one text (a user name and an e-mail, or a
  database that ignores accents), each of them gets limits of its own: more guesses, more right steps and more places in
  the queue, so somebody with one account can then keep the others out. In such an application find the account first and
  pass `account: user?.id ?? email`. The price: after 20 failures, two spellings refused together tell that the account
  exists.

| `reason`    | What refused                                                                                                                    |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `'client'`  | Failures of the client or of its /48, or too many right steps.                                                                  |
| `'account'` | Failures on the account from clients it does not know.                                                                          |
| `'busy'`    | The queue. The attempt was not counted.                                                                                         |
| `'full'`    | Every one of the 50000 records is refusing, so nobody new can be counted. A known client that is not among them is refused too. |

**Tell the user the same thing every time.** `reason` is for your log. Check a dummy hash when the account does not
exist, or the time of the answer tells which accounts do.

### A second factor

Use the same guard and the same `account` for both steps, so failures of both count together. `passed()` ends a step
that was right without finishing the sign-in:

```ts
import { verifyTotpOnce } from '@carnaby/totp';

// Step 1: the password was right, a code is needed.
attempt.passed();

// Step 2, in its own request, for the account of step 1:
using second = await login.begin({ client, account: user.email });
if (!second.allowed) return tooManyRequests(second.retryAfterSeconds);
if (!(await verifyTotpOnce({ secret, code, owner: user.id, replay }))) {
  second.failed();
  return wrongCode();
}
second.succeeded();
```

### A new password

```ts
login.resetAccount({ account: user.email, client });
```

Call it after **every** change of the password, from the settings as well as after a reset, or whoever signed in with the
old one stays known for 30 days. Call it only after the owner proved who they are and the new password is stored. It
forgets the known clients and the failures of the account, and `client`, where the owner is now, becomes known. The client limit stays, so sign the user
in right away instead of sending them back to the form.

## Frameworks

The recipes were run against Fastify 5, Hono 4, Next.js 16 and Better Auth 1.7.

### Fastify

```ts
const clientOf = (request: FastifyRequest) =>
  clientKey({ remoteAddress: request.socket.remoteAddress, headers: request.headers });

app.addHook('onRequest', async (request, reply) => {
  const decision = api.hit(clientOf(request));
  if (decision.allowed) return;
  return reply
    .code(429)
    .header('retry-after', decision.retryAfterSeconds)
    .send({ error: 'Too many requests' });
});
```

Use `request.socket.remoteAddress`, not `request.ip`, which `trustProxy` changes. Express has the same `socket`.

### Hono on Node

```ts
import { getConnInfo } from '@hono/node-server/conninfo';

const clientOf = (c: Context) =>
  clientKey({ remoteAddress: getConnInfo(c).remote.address, headers: c.req.raw.headers });

app.use(async (c, next) => {
  const decision = api.hit(clientOf(c));
  if (decision.allowed) return next();
  c.header('Retry-After', String(decision.retryAfterSeconds));
  return c.json({ error: 'Too many requests' }, 429);
});
```

### Next.js

```ts
// lib/login-guard.ts
import { createClientKey, createLoginGuard, type LoginGuard } from '@carnaby/rate-limit';

export const clientKey = createClientKey({ proxy: { hops: 1 } });

// Next.js may load this file more than once in a process; all copies must count together. Do the same with a limiter.
const shared = globalThis as { loginGuard?: LoginGuard };
export const login = (shared.loginGuard ??= createLoginGuard());
```

```ts
// app/api/login/route.ts
export async function POST(request: Request) {
  const client = clientKey({ headers: request.headers });
  const { email, password } = (await request.json().catch(() => null)) ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') return new Response(null, { status: 400 });
  using attempt = await login.begin({ client, account: email });
  // ... as above
}
```

A route handler reads a body of any size; limit it in the proxy.

### Better Auth

A code must be limited before it is made: a new code replaces the last one and resets its attempts.

```ts
import { APIError, createAuthMiddleware } from 'better-auth/api';

const clientKey = createClientKey({ proxy: { hops: 1 } });

betterAuth({
  hooks: {
    before: createAuthMiddleware(async (ctx) => {
      if (ctx.path !== '/email-otp/send-verification-otp') return;
      const client = clientKey({ headers: ctx.headers ?? {} });
      const email: unknown = ctx.body?.email;
      if (typeof email !== 'string') throw new APIError('BAD_REQUEST');
      // The same answer as for a code that was sent, so nobody learns which addresses have an account.
      if (!perClient.hit(client).allowed || !codes.hit(email.trim().toLowerCase()).allowed) {
        return ctx.json({ success: true });
      }
    }),
  },
});
```

## Memory

Keys are stored as hashes, so their length does not matter and addresses do not end up in a memory dump. Measured on
Node 24: a limiter with 10000 keys takes about 5 MB with 5 hits per key and 100 MB with 1000. A login guard starts
empty and takes about 80 MB after an attack that fills its memory (50000 clients, networks and accounts each) with one
failure per key. The most it can take, with every limit used up on every key, is about 240 MB.

## Errors

A wrong setting, or a key that is not a string, throws a `TypeError` that names the setting and never quotes the key,
the address or the account. Nothing else throws.
