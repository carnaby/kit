import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createClientKey,
  createLoginGuard,
  type LoginAttempt,
  type LoginGuard,
  type LoginGuardOptions,
} from '../src/index.ts';
import { buildLoginGuard } from '../src/login-guard.ts';
import { WindowStore } from '../src/store.ts';
import { typeError } from './helpers.ts';

type Allowed = Extract<LoginAttempt, { allowed: true }>;

const OWNER = 'owner@example.com';
const HOME = '192.0.2.1';
const QUARTER = 900_000;

let t = 0;
let guard: LoginGuard;
beforeEach(() => {
  t = 0;
  guard = createLoginGuard({ now: () => t });
});

async function allowed(client: string, account: string, on = guard): Promise<Allowed> {
  const attempt = await on.begin({ client, account });
  if (!attempt.allowed) throw new Error(`refused: ${attempt.reason}`);
  return attempt;
}
const fail = async (client: string, account: string, on = guard) =>
  (await allowed(client, account, on)).failed();
const succeed = async (client: string, account: string) => (await allowed(client, account)).succeeded();
/** The reason of a refusal, or 'allowed'; an allowed attempt is given back. */
async function probe(client: string, account: string, on = guard): Promise<string> {
  const attempt = await on.begin({ client, account });
  if (!attempt.allowed) return attempt.reason;
  attempt.passed();
  return 'allowed';
}

describe('an attack on one account', () => {
  it('lets the owner in from a known address while others attack the account', async () => {
    await succeed(HOME, OWNER);
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await guard.begin({ client: '203.0.113.9', account: OWNER })).toMatchObject({
      allowed: false,
      reason: 'account',
      retryAfterSeconds: 900,
    });
    expect(await probe(HOME, OWNER)).toBe('allowed');
    t = QUARTER;
    expect(await probe('203.0.113.9', OWNER)).toBe('allowed');
  });

  it('stops at 100 failures a day', async () => {
    for (let round = 0; round < 5; round += 1) {
      for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${round * 20 + i}`, OWNER);
      t += QUARTER;
    }
    expect(await guard.begin({ client: '203.0.113.9', account: OWNER })).toMatchObject({
      reason: 'account',
      retryAfterSeconds: 86_400 - 5 * 900,
    });
  });

  it('lets the owner go first when strangers fill the queue', async () => {
    await succeed(HOME, OWNER);
    const running: Allowed[] = [];
    for (let i = 0; i < 4; i += 1) running.push(await allowed(`198.51.100.${i}`, `a${i}`));
    const waiting = Array.from({ length: 16 }, (_, i) =>
      guard.begin({ client: `203.0.113.${i}`, account: `b${i}` }),
    );
    expect(await probe('203.0.113.99', OWNER)).toBe('busy');
    const owner = guard.begin({ client: HOME, account: OWNER });
    running[0]?.failed();
    expect(await owner).toMatchObject({ allowed: true });
    const first = await Promise.race([...waiting, Promise.resolve('still waiting')]);
    expect(first).toBe('still waiting');
  });

  it('does not count failures from a known address against the account', async () => {
    await succeed(HOME, OWNER);
    for (let i = 0; i < 19; i += 1) await fail(`198.51.100.${i}`, OWNER);
    for (let i = 0; i < 5; i += 1) await fail(HOME, OWNER);
    expect(await probe('203.0.113.9', OWNER)).toBe('allowed');
  });
});

describe('an attacker with an account of their own', () => {
  const MALLORY = 'mallory@example.com';

  it.each([
    ['six networks of one /48', (i: number) => `2001:db8:1:${i}::/64`],
    ['six IPv4 addresses', (i: number) => `198.51.100.${i}`],
  ])('does not keep the owner out by signing in from %s', async (_name, client) => {
    await succeed(HOME, OWNER);
    for (let i = 0; i < 6; i += 1) await succeed(client(i), MALLORY);
    const attack = Array.from({ length: 12 }, (_, i) =>
      guard.begin({ client: client(i % 6), account: MALLORY }),
    );
    // Two of them run; the rest has no seat, so the owner need not wait for any of them.
    expect(await probe(HOME, OWNER)).toBe('allowed');
    const results = await Promise.all(attack);
    expect(results.filter((attempt) => attempt.allowed)).toHaveLength(2);
    expect(results.filter((attempt) => !attempt.allowed && attempt.reason === 'busy')).toHaveLength(10);
  });

  it('strangers who guess at an account take no place from its owner', async () => {
    await succeed(HOME, OWNER);
    for (let i = 0; i < 3; i += 1) await allowed(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('allowed');
  });

  it('one /48 of strangers holds at most four places', async () => {
    const all = await Promise.all(
      Array.from({ length: 4 }, (_, i) => guard.begin({ client: `2001:db8:1:${i}::/64`, account: `a${i}` })),
    );
    expect(all.every((attempt) => attempt.allowed)).toBe(true);
    expect(await probe('2001:db8:1:9::/64', 'a9')).toBe('busy');
    const other = guard.begin({ client: '2001:db8:2:9::/64', account: 'a9' });
    for (const attempt of all) if (attempt.allowed) attempt.failed();
    expect(await other).toMatchObject({ allowed: true });
  });

  it('known clients take no place from the strangers of their /48', async () => {
    const wide = createLoginGuard({ now: () => t, maxConcurrent: 16 });
    for (let i = 0; i < 4; i += 1) {
      (await allowed(`2001:db8:1:${i}::/64`, `user${i}`, wide)).succeeded();
      await allowed(`2001:db8:1:${i}::/64`, `user${i}`, wide);
    }
    expect(await probe('2001:db8:1:ffff::/64', 'user99', wide)).toBe('allowed');
  });

  it('may not get new right steps by resetting the password', async () => {
    for (let i = 0; i < 30; i += 1) await succeed(HOME, MALLORY);
    guard.resetAccount({ account: MALLORY, client: HOME });
    expect(await probe(HOME, MALLORY)).toBe('client');
  });

  it('may sign in 30 times in 15 minutes', async () => {
    for (let i = 0; i < 30; i += 1) {
      const attempt = await allowed(HOME, MALLORY);
      if (i % 2 === 0) attempt.succeeded();
      else attempt.passed();
    }
    expect(await guard.begin({ client: HOME, account: MALLORY })).toMatchObject({
      allowed: false,
      reason: 'client',
      retryAfterSeconds: 900,
    });
    expect(await probe(HOME, OWNER)).toBe('allowed');
    // The same account from elsewhere: knowing the password does not lock the owner out.
    expect(await probe('203.0.113.9', MALLORY)).toBe('allowed');
    t = QUARTER;
    expect(await probe(HOME, MALLORY)).toBe('allowed');
  });

  it('may do so once per /48, not once per /64', async () => {
    for (let i = 0; i < 30; i += 1) await succeed(`2001:db8:1:${i}::/64`, MALLORY);
    expect(await probe('2001:db8:1:ffff::/64', MALLORY)).toBe('client');
    expect(await probe('2001:db8:2:1::/64', MALLORY)).toBe('allowed');
  });

  it('failures and refusals do not use up the right steps', async () => {
    for (let i = 0; i < 28; i += 1) await succeed(HOME, OWNER);
    for (let i = 0; i < 3; i += 1) await fail(HOME, OWNER);
    const running = [await allowed(HOME, OWNER), await allowed(HOME, OWNER)];
    for (let i = 0; i < 5; i += 1) expect(await probe(HOME, OWNER)).toBe('client');
    for (const attempt of running) attempt.succeeded();
    expect(await probe('203.0.113.9', OWNER)).toBe('allowed');
    expect(await guard.begin({ client: HOME, account: OWNER })).toMatchObject({ reason: 'client' });
    t = QUARTER;
    expect(await probe(HOME, OWNER)).toBe('allowed');
  });
});

describe('the client limit', () => {
  it('holds over all accounts, known or not', async () => {
    await succeed(HOME, OWNER);
    for (let i = 0; i < 5; i += 1) await fail(HOME, `user${i}`);
    expect(await guard.begin({ client: HOME, account: 'user9' })).toMatchObject({
      allowed: false,
      reason: 'client',
      retryAfterSeconds: 900,
    });
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('stops at 20 failures a day', async () => {
    for (let round = 0; round < 4; round += 1) {
      for (let i = 0; i < 5; i += 1) await fail(HOME, `user${round}-${i}`);
      t += QUARTER;
    }
    expect(await probe(HOME, 'user9')).toBe('client');
  });

  it('limits an IPv6 /48 as a whole', async () => {
    const clientKey = createClientKey({ proxy: 'none' });
    const from = (remoteAddress: string) => clientKey({ remoteAddress, headers: {} });
    for (let i = 0; i < 20; i += 1) await fail(from(`2001:db8:1:${i}::1`), `user${i}`);
    expect(await probe(from('2001:db8:1:ffff::1'), 'user99')).toBe('client');
    expect(await probe(from('2001:db8:2::1'), 'user99')).toBe('allowed');
  });

  it('does not stop a known client for what the rest of its /48 does', async () => {
    await succeed('2001:db8:1:1::/64', OWNER);
    for (let i = 0; i < 20; i += 1) await fail(`2001:db8:1:${100 + i}::/64`, `user${i}`);
    expect(await probe('2001:db8:1:2::/64', OWNER)).toBe('client');
    expect(await probe('2001:db8:1:1::/64', OWNER)).toBe('allowed');
    // Its own limit holds, and only for the account it is known for.
    expect(await probe('2001:db8:1:1::/64', 'user99')).toBe('client');
    for (let i = 0; i < 5; i += 1) await fail('2001:db8:1:1::/64', OWNER);
    expect(await probe('2001:db8:1:1::/64', OWNER)).toBe('client');
  });

  it('does not count failures of known clients against their /48', async () => {
    for (let i = 0; i < 4; i += 1) {
      await succeed(`2001:db8:1:${i}::/64`, `user${i}`);
      for (let n = 0; n < 5; n += 1) await fail(`2001:db8:1:${i}::/64`, `user${i}`);
    }
    expect(await probe('2001:db8:1:ffff::/64', 'user99')).toBe('allowed');
  });

  it('gives a right attempt back to the /48 too', async () => {
    for (let i = 0; i < 25; i += 1) await succeed(`2001:db8:1:${i}::/64`, `user${i}`);
    expect(await probe('2001:db8:1:ffff::/64', 'user99')).toBe('allowed');
  });

  it('counts a raw address like its key', async () => {
    for (let i = 0; i < 5; i += 1) await fail(`2001:db8:1:2::${i + 1}`, `user${i}`);
    expect(await probe('2001:db8:1:2::/64', 'user9')).toBe('client');
    expect(await probe('2001:DB8:1:2:ffff::9', 'user9')).toBe('client');
    for (let i = 0; i < 15; i += 1) await fail(`2001:db8:1:${100 + i}::1`, `user${i}`);
    expect(await probe('2001:db8:1:ffff::1', 'user9')).toBe('client');
    for (let i = 0; i < 5; i += 1) await fail(`::ffff:${HOME}`, `user${i}`);
    expect(await probe(HOME, 'user9')).toBe('client');
  });

  it('is the reason when the account refuses for as long', async () => {
    for (let i = 0; i < 5; i += 1) await fail(HOME, OWNER);
    for (let i = 0; i < 15; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('does not put IPv4 clients or unknown ones together', async () => {
    for (let i = 0; i < 25; i += 1) await fail(`192.0.2.${i}`, `user${i}`);
    expect(await probe('192.0.2.200', 'user99')).toBe('allowed');
  });

  it('counts before the check, so parallel guesses do not pass the limit', async () => {
    let failures = 0;
    for (let round = 0; round < 10; round += 1) {
      const attempts = await Promise.all(
        Array.from({ length: 10 }, (_, i) => guard.begin({ client: HOME, account: `user${round}-${i}` })),
      );
      const running = attempts.filter((attempt) => attempt.allowed);
      expect(running.length).toBeLessThanOrEqual(2);
      failures += running.length;
      for (const attempt of running) attempt.failed();
    }
    expect(failures).toBe(5);
  });
});

describe('what counts', () => {
  it('a refusal by one limit does not use up the other', async () => {
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER);
    for (let i = 0; i < 10; i += 1) expect(await probe(HOME, OWNER)).toBe('account');
    for (let i = 0; i < 5; i += 1) await fail(HOME, `user${i}`);
    for (let i = 0; i < 50; i += 1) expect(await probe(HOME, 'other')).toBe('client');
    expect(await probe('203.0.113.9', 'other')).toBe('allowed');
  });

  it('a success gives back only its own attempt', async () => {
    for (let i = 0; i < 4; i += 1) await fail(HOME, OWNER);
    await succeed(HOME, 'attacker@example.com');
    await fail(HOME, OWNER);
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('a success of the owner does not give an attacker new attempts', async () => {
    for (let i = 0; i < 19; i += 1) await fail(`198.51.100.${i}`, OWNER);
    await succeed(HOME, OWNER);
    await fail('198.51.100.50', OWNER);
    expect(await probe('198.51.100.51', OWNER)).toBe('account');
  });

  it('passed() counts nothing and remembers nothing', async () => {
    for (let i = 0; i < 10; i += 1) (await allowed(HOME, OWNER)).passed();
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('account');
  });

  it('wrong passwords and wrong codes count together', async () => {
    for (let i = 0; i < 2; i += 1) await fail(HOME, OWNER);
    for (let i = 0; i < 3; i += 1) {
      (await allowed(HOME, OWNER)).passed();
      await fail(HOME, OWNER);
    }
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('the first outcome wins', async () => {
    for (let i = 0; i < 5; i += 1) {
      const attempt = await allowed(HOME, OWNER);
      attempt.failed();
      attempt.succeeded();
      attempt.passed();
    }
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('a success after a failure does not make the address known', async () => {
    const attempt = await allowed(HOME, OWNER);
    attempt.failed();
    attempt.succeeded();
    for (let i = 0; i < 19; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('account');
  });

  it('an error during the check is a failure and frees the place', async () => {
    const one = createLoginGuard({ now: () => t, maxConcurrent: 1 });
    for (let i = 0; i < 5; i += 1) {
      await expect(async () => {
        using _attempt = await allowed(HOME, OWNER, one);
        throw new Error('database is down');
      }).rejects.toThrow('database is down');
    }
    expect(await probe(HOME, OWNER, one)).toBe('client');
    expect(await probe('203.0.113.9', OWNER, one)).toBe('allowed');
  });

  it('a refused attempt can be declared with using too', async () => {
    const one = createLoginGuard({ now: () => t, maxConcurrent: 1 });
    const allowedIn = async (client: string) => {
      using attempt = await one.begin({ client, account: OWNER });
      return attempt.allowed ? 'allowed' : attempt.reason;
    };
    for (let i = 0; i < 5; i += 1) expect(await allowedIn(HOME)).toBe('allowed');
    expect(await allowedIn(HOME)).toBe('client');
    const other = '203.0.113.9';
    const running = await allowed(other, OWNER, one);
    const waiting = one.begin({ client: other, account: OWNER });
    expect(await allowedIn(other)).toBe('busy');
    running.passed();
    await waiting;
  });

  it('leaving the block after an outcome changes nothing', async () => {
    for (let i = 0; i < 10; i += 1) {
      using attempt = await allowed(HOME, OWNER);
      attempt.passed();
    }
    expect(await probe(HOME, OWNER)).toBe('allowed');
  });

  it('being busy is not counted', async () => {
    const one = createLoginGuard({ now: () => t, maxConcurrent: 1 });
    const running = await allowed(HOME, OWNER, one);
    const waiting = one.begin({ client: HOME, account: OWNER });
    for (let i = 0; i < 50; i += 1) {
      expect(await one.begin({ client: HOME, account: OWNER })).toMatchObject({
        allowed: false,
        reason: 'busy',
        retryAfterSeconds: 1,
      });
    }
    running.passed();
    const next = await waiting;
    if (next.allowed) next.passed();
    for (let i = 0; i < 5; i += 1) await fail(HOME, OWNER, one);
    expect(await probe(HOME, OWNER, one)).toBe('client');
  });
});

describe('a check that never ends', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('is a failure after 60 seconds, whatever it says later', async () => {
    const slow = await Promise.all([allowed(HOME, OWNER), allowed(HOME, OWNER)]);
    expect(await probe(HOME, OWNER)).toBe('busy');
    vi.advanceTimersByTime(60_000);
    for (const attempt of slow) attempt.succeeded();
    for (let i = 0; i < 3; i += 1) await fail(HOME, OWNER);
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('does not make the address known when it succeeds too late', async () => {
    const slow = await allowed(HOME, OWNER);
    vi.advanceTimersByTime(60_000);
    slow.succeeded();
    for (let i = 0; i < 19; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('account');
  });
});

describe('the account', () => {
  it('is one in every spelling', async () => {
    const wide = String.fromCharCode(0xff2f, 0xff37, 0xff2e, 0xff25, 0xff32); // OWNER in full-width letters
    const spellings = [
      OWNER,
      ' Owner@Example.com ',
      `${wide}@example.com`,
      `${' '.repeat(5_000)}${OWNER}`,
      `\t${OWNER}\n`,
    ];
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, spellings[i % spellings.length] as string);
    for (const spelling of spellings) expect(await probe('203.0.113.9', spelling)).toBe('account');
    expect(await probe('203.0.113.9', 'owner2@example.com')).toBe('allowed');
  });

  it('does not cost more for a text made to be slow', async () => {
    const normalize = vi.spyOn(String.prototype, 'normalize');
    try {
      // Marks in the wrong order: putting them in order takes the square of their number.
      const slow = `a${String.fromCharCode(0x0f73, 0x0f75, 0x0f81).repeat(3_000)}`;
      expect(await probe(HOME, slow)).toBe('allowed');
      guard.resetAccount({ account: slow });
      expect(normalize.mock.contexts.filter((text) => String(text).length > 512)).toEqual([]);
      await probe(HOME, 'a'.repeat(512));
      expect(normalize).toHaveBeenCalledTimes(1);
    } finally {
      normalize.mockRestore();
    }
  });

  it('is one for all texts over 512 characters, spaces around it aside', async () => {
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, `${i}${'x'.repeat(512)}`);
    expect(await probe('203.0.113.9', 'y'.repeat(100_000))).toBe('account');
    expect(await probe('203.0.113.9', 'y'.repeat(512))).toBe('allowed');
    expect(await probe('203.0.113.9', '')).toBe('allowed');
    guard.resetAccount({ account: 'z'.repeat(513) });
    expect(await probe('203.0.113.9', 'y'.repeat(513))).toBe('allowed');
  });

  it('is stored as a hash, like the client', async () => {
    const check = vi.spyOn(WindowStore.prototype, 'check');
    try {
      await probe('2001:db8:1:2::/64', OWNER);
      await probe(HOME, 'x'.repeat(300));
      expect(check.mock.calls.length).toBeGreaterThanOrEqual(7);
      for (const [key] of check.mock.calls) expect(key).toMatch(/^[\w-]{43}$/);
    } finally {
      check.mockRestore();
    }
  });

  it('may be any text', async () => {
    for (const account of [
      '',
      ' ',
      String.fromCharCode(0xd800),
      String.fromCharCode(0),
      'x'.repeat(1024 * 1024),
    ]) {
      expect(await probe(HOME, account)).toBe('allowed');
    }
  });
});

describe('resetAccount', () => {
  it('forgets the known addresses and the failures of that account only', async () => {
    await succeed(HOME, OWNER);
    await succeed(HOME, 'other@example.com');
    for (const account of [OWNER, 'other@example.com']) {
      for (let i = 0; i < 20; i += 1)
        await fail(`${account === OWNER ? '198.51.100' : '203.0.113'}.${i}`, account);
    }
    guard.resetAccount({ account: ` ${OWNER.toUpperCase()}` });
    expect(await probe('192.0.2.77', OWNER)).toBe('allowed');
    expect(await probe('192.0.2.77', 'other@example.com')).toBe('account');
    expect(await probe(HOME, 'other@example.com')).toBe('allowed');
    for (let i = 20; i < 40; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('account');
  });

  it('knows the address the owner reset it from', async () => {
    guard.resetAccount({ account: OWNER, client: HOME });
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe(HOME, OWNER)).toBe('allowed');
  });

  it('changes nothing when the clock is broken', async () => {
    let time = 0;
    const own = createLoginGuard({ now: () => time });
    (await allowed(HOME, OWNER, own)).succeeded();
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER, own);
    time = Number.NaN;
    expect(() => own.resetAccount({ account: OWNER, client: HOME })).toThrow(typeError('Login guard: '));
    time = 0;
    expect(await probe(HOME, OWNER, own)).toBe('allowed');
    expect(await probe('203.0.113.9', OWNER, own)).toBe('account');
  });

  it('knows a raw address by its key', async () => {
    guard.resetAccount({ account: OWNER, client: '2001:db8:1:2::1' });
    for (let i = 0; i < 20; i += 1) await fail(`198.51.100.${i}`, OWNER);
    expect(await probe('2001:db8:1:2::/64', OWNER)).toBe('allowed');
  });

  it('leaves the client limit alone', async () => {
    for (let i = 0; i < 5; i += 1) await fail(HOME, OWNER);
    guard.resetAccount({ account: OWNER, client: HOME });
    expect(await probe(HOME, OWNER)).toBe('client');
  });

  it('does not remember an address whose check began before the reset', async () => {
    const attacker = await allowed('198.51.100.200', OWNER);
    const bystander = await allowed('198.51.100.201', 'other@example.com');
    guard.resetAccount({ account: OWNER });
    attacker.succeeded();
    bystander.succeeded();
    for (const account of [OWNER, 'other@example.com']) {
      for (let i = 0; i < 20; i += 1)
        await fail(`${account === OWNER ? '192.0.2' : '203.0.113'}.${i}`, account);
    }
    expect(await probe('198.51.100.200', OWNER)).toBe('account');
    expect(await probe('198.51.100.201', 'other@example.com')).toBe('allowed');
  });
});

describe('a full memory', () => {
  it('refuses new clients when every one it remembers is refused', async () => {
    const small = buildLoginGuard({ now: () => t, client: { per15Minutes: 1 } }, 100);
    for (let i = 0; i < 100; i += 1) await fail(`198.51.100.${i}`, `user${i}`, small);
    expect(await small.begin({ client: HOME, account: OWNER })).toMatchObject({
      allowed: false,
      reason: 'full',
      retryAfterSeconds: 900,
    });
    expect(await probe('198.51.100.7', OWNER, small)).toBe('client');
    t = QUARTER;
    expect(await probe(HOME, OWNER, small)).toBe('allowed');
  });
});

describe('options', () => {
  it('can only be stricter', async () => {
    const strict = createLoginGuard({ now: () => t, client: { per15Minutes: 2 }, account: { perDay: 3 } });
    for (let i = 0; i < 2; i += 1) await fail(HOME, OWNER, strict);
    expect(await probe(HOME, OWNER, strict)).toBe('client');
    await fail('203.0.113.9', OWNER, strict);
    expect(await probe('203.0.113.10', OWNER, strict)).toBe('account');
  });

  it.each([
    { client: { per15Minutes: 6 } },
    { client: { per15Minutes: 0 } },
    { client: { per15Minutes: 1.5 } },
    { client: { perDay: 21 } },
    { client: { perDay: 0 } },
    { client: 5 },
    { account: { per15Minutes: 21 } },
    { account: { perDay: 101 } },
    { account: { perDay: null } },
    { account: null },
    { maxConcurrent: 0 },
    { maxConcurrent: 17 },
    { maxConcurrent: '4' },
    { now: 1 },
    null,
  ])('refuses %j', (options) => {
    expect(() => createLoginGuard(options as unknown as LoginGuardOptions)).toThrow(
      typeError('Login guard: '),
    );
  });

  it.each([
    undefined,
    {},
    { client: '', account: 'secret-account' },
    { client: 7, account: 'secret-account' },
    { client: 'secret-client' },
    { client: 'secret-client', account: 7 },
    { client: 'secret-client', account: { $ne: null } },
  ])('refuses begin(%j) without quoting it', async (who) => {
    const error: unknown = await guard
      .begin(who as { client: string; account: string })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TypeError);
    expect((error as Error).message).toMatch(/^Login guard: /);
    expect((error as Error).message).not.toContain('secret');
  });

  it('refuses resetAccount without an account', () => {
    for (const who of [
      undefined,
      {},
      { account: 7 },
      { account: OWNER, client: '' },
      { account: OWNER, client: 7 },
    ]) {
      expect(() => guard.resetAccount(who as { account: string })).toThrow(typeError('Login guard: '));
    }
  });

  it('refuses a broken clock', async () => {
    const broken = createLoginGuard({ now: () => Number.NaN });
    await expect(broken.begin({ client: HOME, account: OWNER })).rejects.toThrow(typeError('Login guard: '));
  });
});
