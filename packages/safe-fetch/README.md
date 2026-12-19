# @carnaby/safe-fetch

An HTTP client for Node that refuses to reach private networks. It guards against server-side request forgery (SSRF):
an attacker, or a mistake, that makes your server fetch an address on your own network, a cloud metadata endpoint
or the machine itself.

- Every hop is checked: the URL before any connection, and the IP address inside the socket's DNS lookup, so the
  address that is validated is the address that is connected to (no DNS-rebinding window).
- Redirects are followed by hand, at most 3, and each one goes through the same checks. Only `GET` and `HEAD` follow
  redirects; any other method gets `redirect_rejected`.
- By default only public addresses over `https://` on port 443 can be reached. A short allowlist (`parsePrivateHosts`)
  opens named hosts, addresses or ranges on your own network.
- Credentials are attached per hop, only to hops your code accepts, and any echo of them is redacted from the
  response. Errors carry a code and a few safe fields, never a URL path, a query, a cause or a secret.

Node 24 or newer, ESM only. It depends on `undici`.

```sh
npm install @carnaby/safe-fetch
```

## Usage

```ts
import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';

// Parse the allowlist once, at startup, and reuse the object (see "The allowlist" below).
const privateHosts = parsePrivateHosts(process.env.ALLOW_PRIVATE_HOSTS);

const response = await safeFetch(
  'https://api.example.com/v1/items',
  { headers: { accept: 'application/json' } },
  { privateHosts },
);
console.log(response.status, await response.json());
```

`privateHosts: null` means public addresses only. `createSafeFetch` returns a `fetch`-compatible function for
clients that take one. It accepts a URL string or a `URL` object, not a `Request`:

```ts
import { createSafeFetch, parsePrivateHosts } from '@carnaby/safe-fetch';

const privateHosts = parsePrivateHosts('homeassistant.lan, 192.168.1.0/24');
const guardedFetch = createSafeFetch({ privateHosts, userAgent: 'my-app/1.0' });

const response = await guardedFetch('http://homeassistant.lan:8123/api/', { method: 'GET' });
console.log(response.ok);
```

### Options

| Option         | Default    | Meaning                                                                             |
| -------------- | ---------- | ----------------------------------------------------------------------------------- |
| `privateHosts` | required   | The parsed allowlist, or `null` for public addresses only.                          |
| `credentials`  | none       | `CredentialProvider` functions, called on every hop; see "Credentials".             |
| `beforeHop`    | none       | Called with every checked hop URL; see "The final URL".                             |
| `redactValues` | none       | A key an SDK attaches, redacted like credentials; see "Values you attach yourself". |
| `limits`       | `'strict'` | `'strict'` or `'streaming'`; see "Limits".                                          |
| `maxBytes`     | 5 MB       | `strict`: can only be lowered. `streaming`: caps the 2xx body; none by default.     |
| `timeoutMs`    | 10 s       | The whole request, body included. In `strict` it can only be lowered.               |
| `maxRedirects` | 3          | Can only be lowered.                                                                |
| `userAgent`    | none       | Sent as `User-Agent` unless the caller's headers set one.                           |

A value that is not a finite number is ignored, so no bad option can lift a cap; the one exception is `maxBytes` in
`streaming`, where a missing value means no cap and any other value that is not a finite number is refused with
`failed` before anything is sent.

A global `FormData` body is sent as `multipart/form-data` with its boundary and length, as `fetch` sends it. A
`content-type` you set yourself is kept as it is, so leave it out for a `FormData` body.

## The allowlist

`parsePrivateHosts(raw)` reads a comma- or whitespace-separated list, typically from an environment variable. Empty
input gives `null` (public addresses only). An entry that cannot be used throws a `PrivateHostsError` that names the
entry and what to write instead.

| Entry      | Example                                             | Opens                                           |
| ---------- | --------------------------------------------------- | ----------------------------------------------- |
| Host name  | `homeassistant.lan`                                 | That name, over http or https, on any port.     |
| Wildcard   | `*.lan`                                             | Every name below `lan` (not `lan` itself).      |
| IP address | `192.168.1.20`, `::1`                               | Exactly that address.                           |
| CIDR range | `192.168.1.0/24`                                    | The range. At least `/8` (IPv4) or `/7` (IPv6). |
| Port       | `media-app:3000`, `192.168.1.20:8080`, `[::1]:8080` | The entry, on that port only.                   |

An IPv6 address with a port is written in brackets: `[::1]:8443` opens that address on that port only.

Rules worth knowing:

- Write bare entries: no `http://`, no user name. A range or a wildcard cannot carry a port.
- A **name** entry trusts that name's DNS answers only into the ordinary LAN ranges: `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`. A name never reaches a link-local or a cloud metadata
  address, however it resolves.
- An **address or range** entry opens its addresses to every host name that resolves into them, listed or not,
  including a public name an attacker controls, except link-local and cloud metadata addresses: those only a URL
  naming the IP itself reaches. List loopback or another sensitive address only if no user-supplied URL can reach it.
- `localhost` is refused as a name. To reach the machine itself, list `127.0.0.1` (and `::1`).
- A cloud metadata address (such as `169.254.169.254`) opens only through an entry that names exactly that address,
  never through a range that covers it.
- A port on an **address** entry limits only URLs that name that IP literally. Through DNS, such an entry opens
  nothing.
- A port on a **name** entry is enforced from the URL. It also opens `https` on that port to public addresses.
- The unspecified address, multicast and reserved ranges are never allowed, and a range that would cover the
  IPv4-mapped IPv6 block is refused: list IPv4 ranges as IPv4.

**Parse the allowlist once and reuse the object.** Connection agents are cached by the identity of the
`PrivateHosts` object, so a list parsed per request gets new agents and new connections every time. `entries` on the
object holds the canonical spelling of every entry, for a startup log.

### Modes

Each hop runs in one of three modes, chosen from its URL and the allowlist. The mode decides which addresses the
lookup accepts.

| Mode     | When                                                                    | Addresses the connection may use                                                                             |
| -------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `public` | No allowlist, or an IP literal the list does not cover.                 | Public addresses only. Only `https` on 443.                                                                  |
| `mixed`  | A name over `https` on port 443, or on the port of a `name:port` entry. | Each address is public or allowed by the list.                                                               |
| `lan`    | Plain `http`, another port, or an IP literal that the list covers.      | Each address must be allowed by the list. Plain http never reaches a public address the list does not cover. |

Without an allowlist, or for an IP literal the list does not cover, plain `http` and other ports stop at the URL check
(`plain_http_not_allowed`, `port_not_allowed`). With an allowlist, a name that is not listed over `http` or on another
port runs in `lan` mode: it connects only if it resolves to an address the list allows. If it does not, the error
depends on the answer. When every refused address is public, the code says what the URL did wrong, in phase `dns`:
`plain_http_not_allowed` for an `http://` URL (on any port) and `port_not_allowed` for an https URL on another port.
This holds for a listed name too, when its DNS answers with a public address. When a refused address is private,
local or a metadata address, the code is `blocked_address`, as it is for an empty answer. A name listed only with
other ports gets `port_not_allowed` before any lookup.

## Credentials

A `CredentialProvider` runs on every hop, after that hop's URL passed all checks. It returns the secret to attach
to that hop only, or throws to stop the request. The error it throws reaches your code unchanged.

```ts
import { type CredentialProvider, parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';

const token = process.env.API_TOKEN ?? '';

const apiCredential: CredentialProvider = async (url) => {
  if (url.origin !== 'https://api.example.com') throw new Error('The token is for api.example.com only');
  return { placement: 'bearer', paramName: null, value: token };
};

const response = await safeFetch('https://api.example.com/v1/me', undefined, {
  privateHosts: parsePrivateHosts(undefined),
  credentials: [apiCredential],
});
console.log(response.status);
```

`placement` is `'bearer'` (an `Authorization: Bearer` header), `'header'` (the header named by `paramName`) or
`'query'` (the query parameter named by `paramName`). A credential with any other placement, or a `'header'` or
`'query'` credential without a `paramName`, stops the request with `failed` (phase `url`) before anything is sent.
Query secrets are removed again from a redirect that echoes
them, and attached afresh only if the next hop's provider accepts it.

Both `CredentialProvider` and `HopGuard` (the type of `beforeHop`) receive a second argument, a `HopContext`:
`{ index, redact }`. `index` is 0 for the address you gave, 1 for the first redirect, and so on. `redact(text)`
replaces in `text` the values this request sent on earlier hops, plus `redactValues`, in the spellings described
below. Use it for any text you build from a URL and show to someone else, such as an error message. On hop 0 it
returns the text unchanged: that URL is yours and nothing has been sent yet, so redacting a value there would only
confirm a guess of it. The first argument is still a copy of the hop's URL, so a hook cannot change where the request
goes. A function that declares only the URL still works.

Put secrets in `credentials`, never in `init.headers`. When a redirect leaves the origin, the caller's own
`Authorization`, `Cookie` and `Proxy-Authorization` headers are dropped, like native `fetch` does, but any other
header you set in `init.headers` is sent on to the new origin. Credentials from providers are never carried over:
each hop asks its providers again.

### Values you attach yourself

Keys of your own go through a `CredentialProvider` (or `staticHttpCredential` from `@carnaby/vault`), never into
`init.headers`: a custom header follows a redirect to another origin. `redactValues` is for a key that code outside
the providers attaches, such as an SDK that adds its key to every request it makes. Pass it so that an echo of it is
redacted too: from the response (headers, status text and body), from the `host` of a redirect hop's error and in
`HopContext.redact` of a redirect hop, exactly as provider values are. Hop 0 is never redacted. An empty string is
ignored; anything other than an array of strings fails the request with `failed`.

`redactValues` only redacts: it never restricts where a value goes. The SDK still sends its key on every hop, so pair
it with a binding guard in `beforeHop` that stops a redirect to another target (`vaultSdkCredential` from
`@carnaby/vault` returns the key, the guard and the list together), or follow no redirects with `maxRedirects: 0`.

```ts
import { createSafeFetch, parsePrivateHosts } from '@carnaby/safe-fetch';

const apiKey = process.env.API_KEY ?? '';

// No redirect is followed, so the key the SDK attaches never leaves the address it calls.
const sdkFetch = createSafeFetch({
  privateHosts: parsePrivateHosts(undefined),
  redactValues: [apiKey],
  maxRedirects: 0,
});
// Give the SDK both: new SdkClient({ apiKey, fetch: sdkFetch })
```

### What is redacted

Echo redaction is a defence in depth for an upstream that accidentally reflects a credential it was sent (in an
error message, a request dump, a header). It is not a guarantee: the upstream received the value, and it can
return it in any form it likes. Whoever connects an API that echoes its key is responsible for that API.

The values a request sent are redacted from the response (headers, status text and body) in a bounded set of
spellings:

- as they are, in any case, letter by letter (`ß` is not `ss`, and letters outside the Basic Multilingual Plane, such
  as Deseret, are compared as they are);
- URL-encoded once, with `+` read as a space, whichever characters the encoder left raw;
- JSON-escaped once, including `\uXXXX` and `\/`;
- URL-encoded inside JSON-escaped text (a URL with an encoded key, in JSON);
- as base64 or base64url, also inside a longer encoded string such as `user:value` in Basic auth;
- for a digits-only value, as a number in another spelling (see below).

Inside a string of a JSON body, the string is decoded first, so JSON carried in a JSON string gets one level more.

Not redacted: a value encoded twice or more (URL-encoded twice, URL-encoded JSON with escapes, JSON escaped twice in
plain text, JSON three levels deep in a JSON body), a digits-only value written as a number inside a string
(`"1.23e20"`), a partial echo (the last four characters, say) and any other transformation (a hash, hex, a value
split across fields). An error body larger than 64 kB plus a slack (see "Limits") is cut before it is redacted, so it is no longer
JSON and gets only the text spellings: JSON inside a JSON string and number spellings are not caught there.
The tests in
[`redact-contract.test.ts`](https://github.com/carnaby/kit/blob/main/packages/safe-fetch/test/redact-contract.test.ts)
list both sides of this boundary.

A body that is valid JSON, whatever its `content-type` says (a leading byte order mark is allowed and kept), is
redacted token by token: only a key, a string or a number that carries a value is replaced (a number with
`"[REDACTED]"`), everything else stays byte for byte, and the body stays valid JSON. A value is also caught as a
number in another spelling, such as `1.2345678901e10` for `12345678901` or `-1.23456789e9` for `-1234567890`; a number
that only shares digits with a value, such as `1234567.8901`, is left alone. If a value is still found in the text
after that (a value that is itself JSON echoed as structure, or one spread over two tokens, the contents of the tokens
escaped or not), what the token pass produced gets plain-text redaction on top, so redaction wins over validity. Such
a value is found when the server writes the structure as the value has it; with other whitespace between the tokens,
or a number written another way, it is not. Any other body gets plain-text redaction; a body with nothing echoed goes
out as it arrived. Plain-text redaction replaces each echo in place, in any of the spellings above except base64, and
keeps the rest readable; a string that still holds a spelling after that is replaced whole. When a value holds `%` or
a backslash, the characters that start an escape, an echo of it could take the start of an escape that another echo
begins with: then every echo replaces its whole string (in a JSON body, its whole token).

Redaction runs on the main thread, without a parse tree and without recursion. Every search is one pass of one
automaton over all values (Aho–Corasick), so its time and memory grow with the size of the body only, whatever the
values look like or how many there are: a repetitive value such as `"ab" + "a".repeat(2046)` costs what a random one
does. Building it costs time and memory in proportion to the total length of the values: a few keys take well under a
millisecond (and about 5 ms once per process for a table of letter cases); 300 values of 4 kB take about 1 s and 110
MB for letters and digits, about 1.4 s and 190 MB with punctuation, and about 3.4 s and 530 MB outside ASCII, and up
to as much again on the first echo. `redactEcho` keeps the last one it built and reuses it while it is passed the same
strings; every other call builds its own. On a fast machine a typical 5 MB body takes about 0.05 to 0.2 s. The
costliest shapes we know (many short strings, or one long one, full of JSON and percent escapes) take about 0.35 s for
5 MB, JSON or not, and up to about 1.2 s with an echo whose escapes are placed back. Their memory is mostly garbage
the engine collects when it must: they complete in a 64 MB heap (`--max-old-space-size=64`), and with an unconstrained
heap the process can grow by up to about 400 MB while such bodies, with an echo, follow one another. To bound time and
memory, lower `maxBytes`, or the heap with `--max-old-space-size`.

The companion package [`@carnaby/vault`](https://github.com/carnaby/kit/tree/main/packages/vault) provides providers
that read encrypted secrets bound to their target.

## Checking a URL before saving it

`checkUrl(url, privateHosts)` runs the checks `safeFetch` makes on a URL before it connects, without a request and
without DNS: the scheme, a user name or password, plain `http`, the port, and an IP literal against the list. It never
throws. It returns `{ ok: true }` or `{ ok: false, error }`, where `error` is the `SafeFetchError` that `safeFetch`
would throw for the same input (`hop` 0, phase `url`), so you can show its `code` and `reason` when a user saves
an address.

```ts
import { checkUrl, parsePrivateHosts } from '@carnaby/safe-fetch';

const privateHosts = parsePrivateHosts(process.env.ALLOW_PRIVATE_HOSTS);

const result = checkUrl('http://api.example.com/', privateHosts);
if (!result.ok) console.log(result.error.code, result.error.reason);
```

`ok: true` is not a promise. The addresses a name resolves to are decided only by the connection, so a name that
resolves to a forbidden address is refused later, in phase `dns`. `safeFetch` is the authority; `checkUrl` is a quick
answer for the moment a URL is saved.

## The final URL

The response has no `url`: a request URL can carry a query secret. To learn where the request ended, use `beforeHop`.
It is called with a **copy** of each checked hop URL, before any credential is attached, and its last call is the
final URL. Throwing from it stops the request, and the error reaches your code unchanged.

```ts
import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';

let finalUrl = '';
const response = await safeFetch('https://example.com/short', undefined, {
  privateHosts: parsePrivateHosts(undefined),
  beforeHop: async (url) => {
    finalUrl = `${url.origin}${url.pathname}`; // the query is left out of what we keep
  },
});
console.log(response.status, finalUrl);
```

## Limits

- `limits: 'strict'` (the default): at most 5 MB and 10 s, a 2xx body is read in full and redacted of echoed
  credential values. It is `strict` unless the option is exactly the string `'streaming'`.
- `limits: 'streaming'`: a 2xx body is streamed as it is, with no redaction, no size cap unless `maxBytes` sets one
  and no timeout unless `timeoutMs` sets one. Use it for downloads and server-sent events, with credentials you do not
  mind in the stream.
- `maxBytes` in `streaming` counts the decoded bytes you read and has no ceiling. A `content-length` above it is
  `too_large` before you get the response; a body that grows past it fails with `too_large` while you read it, no
  byte past the cap reaches you, and the connection is closed. Set it, together with `timeoutMs`, whenever you read
  the whole body into memory (`arrayBuffer()`, `text()`, `json()`): without it, a service decides how much you keep,
  and without `timeoutMs` how long you wait.
- `content-length` counts the bytes on the wire, so a compressed response whose `content-length` is above
  `maxBytes` is `too_large` even when its decoded body would fit (in both modes).
- A response encoded with `deflate`, whatever its status (a redirect or an error too), is refused with
  `unsupported_encoding` at its headers, before any of its body is decoded, and `deflate` is left out of the
  `accept-encoding` sent when you set none (`br, gzip, zstd` over https, `gzip` over plain http; a request with
  `Range` gets `identity`, as fetch sends it). undici inflates `deflate` without backpressure, so a body of tens of
  kilobytes could take hundreds of megabytes whatever `maxBytes` says. `gzip`, `br` and `zstd` are decoded within the
  limits. A HEAD request and a response without a body are not affected.

A body outside 2xx (including a 3xx without a `Location`) is an error body, and both modes read it the same way: up to
64 kB (up to the lower of `maxBytes` and 64 kB when `maxBytes` is set), redacted before it is cut. A body that fits in
the limit plus a slack of 16 bytes per byte of the longest value is redacted whole, as JSON when it is JSON, and then
cut; a longer one is cut there and redacted as text, so a value cut in half at the limit is still caught in the text
spellings (a spelling no encoder writes, such as a percent escape with every character as a JSON unicode escape, is
longer than the slack and can stay partly readable at the cut). A larger error body is cut, not `too_large`, and its
`content-length` is not compared with the limit. If
reading it fails for any reason other than an abort of your own signal (it runs out of time: the 10 s default, your
`timeoutMs` or an `AbortSignal.timeout` of yours; the connection drops; the body does not decode), you still get the
response with its status and redacted headers and an **empty** body; nothing already read is returned. Any other abort
of your own signal ends in `aborted`.

The address checks, redirect rules, error rewriting and header redaction are the same in both modes. The response is a
new global `Response`; `content-length`, `content-encoding` and `transfer-encoding` are dropped, because the body is
already decoded.

```ts
import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';

const response = await safeFetch(
  'https://downloads.example.com/archive.tar',
  { signal: AbortSignal.timeout(60_000) },
  { privateHosts: parsePrivateHosts(undefined), limits: 'streaming', timeoutMs: 60_000 },
);
if (response.body) {
  for await (const chunk of response.body) console.log(chunk.byteLength);
}
```

### Reading only the start of a body

The package never cuts a 2xx body short for you. To keep only the start of a page (its `<head>`, say), stream it, read
until you have enough and cancel the rest in `finally`, so an early `return` or a throw closes the connection too.
Leave `maxBytes` out here, or set it well above what you keep: with it, a page whose `content-length` is above it is
`too_large` before you read anything. `timeoutMs` bounds the wait. Check `response.ok` first: an error body is not
the page.

```ts
import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';

const LIMIT = 1024 * 1024;
const response = await safeFetch('https://example.com/page', undefined, {
  privateHosts: parsePrivateHosts(undefined),
  limits: 'streaming',
  timeoutMs: 10_000,
});
if (!response.ok) throw new Error(`Page answered ${response.status}`);
const chunks: Uint8Array[] = [];
let length = 0;
const reader = response.body?.getReader();
try {
  while (reader && length < LIMIT) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value.subarray(0, LIMIT - length));
    length += value.byteLength;
  }
} finally {
  await reader?.cancel();
}
const start = Buffer.concat(chunks).toString('utf8'); // may end inside a character
```

## Errors

Every failure of the request itself is a `SafeFetchError` with a `code`, a generic English `message`, and:

- `hop`: 0 for the address you gave, then one more for each redirect;
- `phase`: where it stopped: `url` (checks before any connection), `dns` (the answer inside the lookup), `connect`
  (opening the connection) or `response`. For `timeout` and `aborted`, `response` means the headers had arrived;
- `host`: a name or IP without path or query, set only for `blocked_address`, `plain_http_not_allowed` and
  `port_not_allowed`. On a redirect hop the host comes from the server's `Location`; a credential value sent on an
  earlier hop, and a `redactValues` entry, is redacted from the `host` of a redirect hop's error
  (`[REDACTED].example.com`). The host of hop 0 is yours and is never redacted;
- `reason`: set only for `invalid_url` and `redirect_rejected`, see below.

No error carries a URL path, a query, a `cause` or a secret, so it is safe to log. The caller's own abort reason is
not kept either.

| Code                     | Meaning                                                                                                                                                                                                  |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_url`            | Not a URL, not `http(s)`, a URL with a user name or password, or a `Request` passed to `createSafeFetch`.                                                                                                |
| `plain_http_not_allowed` | `http://` without an allowlist, to an IP literal the list does not cover, or to a name in `lan` mode whose DNS answer is public (`phase: 'dns'`).                                                        |
| `port_not_allowed`       | A port other than 443 without an allowlist, for an IP literal the list does not cover, for a name listed only with other ports, or for a name in `lan` mode whose DNS answer is public (`phase: 'dns'`). |
| `blocked_address`        | The address, literal or resolved, is private, local or not allowed by the list.                                                                                                                          |
| `redirect_rejected`      | A bad `Location`, a redirect from `https` to `http`, or a redirect of a request that is not `GET` or `HEAD`.                                                                                             |
| `too_many_redirects`     | More redirects than `maxRedirects`.                                                                                                                                                                      |
| `too_large`              | A 2xx body is over `maxBytes` (`strict`, or `streaming` when set). An error body is cut instead.                                                                                                         |
| `timeout`                | `timeoutMs` ran out, or your own `AbortSignal.timeout(...)` fired.                                                                                                                                       |
| `aborted`                | Your `AbortSignal` was aborted any other way.                                                                                                                                                            |
| `connect_failed`         | No connection was opened (refused, no such host, unreachable). Nothing reached the server.                                                                                                               |
| `connection_lost`        | The connection opened and then broke. The request may have reached the server.                                                                                                                           |
| `unsupported_encoding`   | The response is encoded with `deflate`; it is refused at its headers.                                                                                                                                    |
| `failed`                 | Any other failure.                                                                                                                                                                                       |

`reason` tells apart the causes behind two codes:

| Code                | `reason`         | Cause                                                                   |
| ------------------- | ---------------- | ----------------------------------------------------------------------- |
| `invalid_url`       | `malformed`      | The address cannot be parsed.                                           |
| `invalid_url`       | `scheme`         | A scheme other than `http` or `https`.                                  |
| `invalid_url`       | `credentials`    | A user name or password in the URL.                                     |
| `invalid_url`       | `request_object` | A `Request` was given to `createSafeFetch`.                             |
| `redirect_rejected` | `bad_location`   | The `Location` header cannot be parsed.                                 |
| `redirect_rejected` | `downgrade`      | A redirect from `https` to `http`.                                      |
| `redirect_rejected` | `method`         | A redirect of a request that is not GET or HEAD, which is not repeated. |

All other codes have no `reason`. The complete lists are exported as `SAFE_FETCH_ERROR_CODES`, `SAFE_FETCH_PHASES`
and `SAFE_FETCH_ERROR_REASONS` (arrays declared `as const`; the types `SafeFetchErrorCode`, `SafeFetchPhase` and
`SafeFetchErrorReason` are derived from them), for a `switch` the compiler can check or a table of messages.

Errors thrown by your own `beforeHop` or credential providers are not wrapped.

```ts
import { parsePrivateHosts, SafeFetchError, safeFetch } from '@carnaby/safe-fetch';

try {
  await safeFetch('http://192.0.2.10/', undefined, { privateHosts: parsePrivateHosts(undefined) });
} catch (error) {
  if (error instanceof SafeFetchError) {
    console.log(error.code, error.hop, error.phase, error.host);
  }
}
```

## Other exports

`checkUrl` is described above. `isPrivateAddress`, `isMetadataAddress`, `canonicalIp` and `METADATA_ADDRESSES`
expose the address classification. `redactEcho` and `redactEchoJson` apply the echo redaction to your own text or
parsed JSON. The `dnsResolver` option and the `DnsResolver` type exist for tests; `@carnaby/vault/testing` has a fake
resolver.

## TypeScript

The package is ESM only, and its types are published through `exports`. Use `"moduleResolution": "nodenext"` (with
`"module": "nodenext"`; a CommonJS file then `require`s the package, which Node 24 allows) or `"bundler"` (webpack,
esbuild, Vite). `"node"` (node10) does not read `exports` and does not find the package; TypeScript 7 removed it.
`"node16"` refuses to `require` an ES module from a CommonJS file (TS1479). Checked with TypeScript 6.0 and 7.1.

## What it does not do

- It does not make an arbitrary server trustworthy: it limits where requests go, not what an allowed host answers.
- It does not read proxy environment variables or route through a proxy.
- It does not keep cookies or cache anything.
- It guards `safeFetch` calls only. A library that opens its own connections is not covered; give it
  `createSafeFetch` if it accepts a `fetch`.
- It runs on Node, not in a browser.

## License

MIT
