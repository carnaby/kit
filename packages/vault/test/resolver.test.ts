import { inspect } from 'node:util';
import { beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import {
  getResolvedSecretValues,
  type HttpSecretBinding,
  isSecretError,
  type ResolveOptions,
  rememberSecretValue,
  SECRET_ERROR_CODES,
  SecretBindingError,
  SecretNotFoundError,
  SecretResolver,
  type SecretRow,
  SecretsDisabledError,
  SecretsKeyConfigError,
  SecretUnreadableError,
  type SmtpSecretBinding,
  sanitize,
} from '../src/index.ts';
import {
  aadFor,
  type MemoryStore,
  memoryAudit,
  memoryStore,
  newKeyring,
  sealRow,
  type TestUse,
} from './helpers.ts';

const MONITOR: HttpSecretBinding = {
  kind: 'http',
  origin: 'https://status.example',
  pathPrefix: '/',
  placement: 'header',
  paramName: 'X-Monitor-Token',
};
const MAIL: SmtpSecretBinding = { kind: 'smtp', host: 'smtp.example.com', port: 587, user: 'k@example.com' };

const USE: TestUse = { client: 'monitor' };

/** Every way an error could carry a value: message, stack, own properties, inspection and JSON. */
function everythingIn(error: unknown): string {
  const e = error as Error;
  return [e.message, e.stack ?? '', inspect(e, { depth: 5 }), JSON.stringify(e), String(e)].join('\n');
}

async function rejection(pending: Promise<unknown>): Promise<unknown> {
  try {
    await pending;
  } catch (error) {
    return error;
  }
  throw new Error('expected a rejection');
}

describe('SecretResolver', () => {
  let keyring: ReturnType<typeof newKeyring>;
  let row: SecretRow;
  let store: MemoryStore;
  let audit: ReturnType<typeof memoryAudit>;
  let resolver: SecretResolver<TestUse>;

  beforeEach(() => {
    keyring = newKeyring();
    row = sealRow(keyring, { ref: 'monitor-token', binding: MONITOR, value: 'resolver-value-001' });
    store = memoryStore([row]);
    audit = memoryAudit();
    resolver = new SecretResolver({ store, keyring, aadFor, audit });
  });

  it('resolves for a matching URL, records the use as given and remembers the value', async () => {
    const use: TestUse = { client: 'monitor', runId: 'run-1', stepId: 'collect-sources' };
    const resolved = await resolver.resolveForHttp(
      'monitor-token',
      'https://status.example/summary.json',
      use,
      {},
    );
    expect(resolved).toEqual({
      placement: 'header',
      paramName: 'X-Monitor-Token',
      value: 'resolver-value-001',
    });
    expect(getResolvedSecretValues()).toContain('resolver-value-001');
    expect(store.uses).toEqual([{ row, use }]);
    expect(store.uses[0]?.use).toBe(use);
    expect(audit.denied).toEqual([]);
  });

  it('denies another target, audits use_denied without the query and never mentions the value', async () => {
    const use: TestUse = { client: 'monitor', runId: 'run-2', stepId: 'collect-sources' };
    const error = await rejection(
      resolver.resolveForHttp('monitor-token', 'https://evil.example/summary.json?token=1', use, {}),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    const e = error as SecretBindingError;
    expect(e.code).toBe('SECRET_BINDING_MISMATCH');
    expect(e.ref).toBe('monitor-token');
    expect(e.target).toBe('https://evil.example/summary.json');
    expect(e.allowed).toBe('http · https://status.example/ · header X-Monitor-Token');
    expect(e.message).toContain('`monitor-token`');
    expect(e.message).toContain('https://evil.example/summary.json');
    expect(e.message).toContain('http · https://status.example/ · header X-Monitor-Token');
    expect(everythingIn(e)).not.toContain('resolver-value-001');
    expect(everythingIn(e)).not.toContain('token=1');
    expect(isSecretError(e)).toBe(true);
    expect(audit.denied).toEqual([{ row, target: 'https://evil.example/summary.json', use }]);
    expect(store.uses).toEqual([]);
  });

  it('redacts a refused target only with the redactor of the request, never with the process set', async () => {
    rememberSecretValue('remembered-elsewhere-1');
    const target = 'https://evil.example/remembered-elsewhere-1/echoed-1';
    const redact = (text: string) => text.replace('echoed-1', '[REDACTED]');
    const errors = [
      await rejection(resolver.resolveForHttp('monitor-token', target, USE, {})),
      await rejection(resolver.checkHttpUse('monitor-token', target, USE, {})),
      await rejection(resolver.resolveForHttp('monitor-token', target, USE, { redact })),
      await rejection(resolver.checkHttpUse('monitor-token', target, USE, { redact })),
      await rejection(resolver.resolveForHttp('monitor-token', target, USE, {})),
    ];
    const redacted = 'https://evil.example/remembered-elsewhere-1/[REDACTED]';
    const expected = [target, target, redacted, redacted, target];
    expect(errors.map((e) => (e as SecretBindingError).target)).toEqual(expected);
    expect(errors.map((e, i) => (e as Error).message.includes(expected[i] ?? '?'))).toEqual(
      expected.map(() => true),
    );
    expect(audit.denied.map((d) => d.target)).toEqual(expected);
  });

  it('leaves an SMTP target as the application gave it', async () => {
    store.rows.set(
      'smtp-password',
      sealRow(keyring, { ref: 'smtp-password', binding: MAIL, value: 'pw-1234' }),
    );
    rememberSecretValue('remembered-smtp-user-1');
    const error = await rejection(
      resolver.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.example.com', port: 587, user: 'remembered-smtp-user-1' },
        USE,
      ),
    );
    expect((error as SecretBindingError).target).toBe('smtp://remembered-smtp-user-1@smtp.example.com:587');
    expect(audit.denied.map((d) => d.target)).toEqual(['smtp://remembered-smtp-user-1@smtp.example.com:587']);
  });

  it('checks SMTP bindings by host, port and user', async () => {
    store.rows.set(
      'smtp-password',
      sealRow(keyring, { ref: 'smtp-password', binding: MAIL, value: 'pw-1234' }),
    );
    expect(
      await resolver.resolveForSmtp(
        'smtp-password',
        { host: 'SMTP.example.com', port: 587, user: 'k@example.com' },
        { client: 'smtp' },
      ),
    ).toEqual({ value: 'pw-1234' });
    await expect(
      resolver.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.other.com', port: 587, user: 'k@example.com' },
        { client: 'smtp' },
      ),
    ).rejects.toThrow(/smtp:\/\/k@example\.com@smtp\.other\.com:587/);
    await expect(
      resolver.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.example.com', port: 465, user: 'k@example.com' },
        { client: 'smtp' },
      ),
    ).rejects.toBeInstanceOf(SecretBindingError);
    await expect(
      resolver.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.example.com', port: 587, user: 'other@example.com' },
        { client: 'smtp' },
      ),
    ).rejects.toBeInstanceOf(SecretBindingError);
    await expect(
      resolver.resolveForHttp('smtp-password', 'https://smtp.example.com/', { client: 'http-step' }, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
  });

  it('keeps the 0.1.2 shape of its unreadable errors: no reason, no key id', async () => {
    const otherKey = new SecretResolver({ store, keyring: newKeyring(), aadFor });
    const damaged = new SecretResolver({
      store: memoryStore([{ ...row, sealed: `${row.sealed.slice(0, -2)}AA` }]),
      keyring,
      aadFor,
    });
    const badBinding = new SecretResolver({
      store: memoryStore([{ ...row, binding: null as unknown as SecretRow['binding'] }]),
      keyring,
      aadFor,
    });
    const target = 'https://status.example/x';
    const calls = [
      () => otherKey.resolveForHttp('monitor-token', target, USE, {}),
      () => otherKey.checkHttpUse('monitor-token', target, USE, {}),
      () => damaged.resolveForHttp('monitor-token', target, USE, {}),
      () => badBinding.resolveForHttp('monitor-token', target, USE, {}),
      () => badBinding.checkHttpUse('monitor-token', target, USE, {}),
    ];
    for (const call of calls) {
      const error = await call().then(
        () => {
          throw new Error('expected a rejection');
        },
        (reason: unknown) => reason,
      );
      expect(error).toBeInstanceOf(SecretUnreadableError);
      expect(Object.keys(error as object).sort()).toEqual(['code', 'name', 'ref']);
      expect((error as SecretUnreadableError).reason).toBeUndefined();
      expect((error as SecretUnreadableError).keyId).toBeUndefined();
      expect((error as SecretUnreadableError).message).toBe(
        'Secret `monitor-token` cannot be decrypted with the configured keys; replace its value.',
      );
    }
  });

  it('reports missing, unreadable and disabled vault clearly', async () => {
    await expect(resolver.resolveForHttp('missing-token', 'https://f.example/', USE, {})).rejects.toThrow(
      'Secret `missing-token` does not exist.',
    );
    await expect(
      resolver.resolveForHttp('missing-token', 'https://f.example/', USE, {}),
    ).rejects.toBeInstanceOf(SecretNotFoundError);
    const otherKey = new SecretResolver({ store, keyring: newKeyring(), aadFor });
    await expect(
      otherKey.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    await expect(
      otherKey.checkHttpUse('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    // A BLOB read back from a non-STRICT SQLite TEXT column, or any other non-string, is unreadable too.
    for (const sealed of [new TextEncoder().encode(row.sealed), 42, null, undefined]) {
      const odd = new SecretResolver({
        store: memoryStore([{ ...row, sealed: sealed as unknown as string }]),
        keyring,
        aadFor,
      });
      await expect(
        odd.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
        String(sealed),
      ).rejects.toBeInstanceOf(SecretUnreadableError);
    }
    // A binding a store hands back in another shape (a null, a BLOB or a number from a loose column) is damaged too:
    // unreadable, not a refusal of the target, and never audited as a denied use.
    const blob = (s: string) => new TextEncoder().encode(s);
    const damaged: unknown[] = [
      null,
      'http',
      { ...MONITOR, kind: 'ftp' },
      { ...MONITOR, origin: blob(MONITOR.origin) },
      { ...MONITOR, pathPrefix: blob('/') },
      { ...MONITOR, placement: 'cookie' },
      { ...MONITOR, placement: 'query', paramName: 42 },
      { ...MAIL, host: blob(MAIL.host) },
      { ...MAIL, port: '587' },
      { ...MAIL, user: null },
    ];
    for (const binding of damaged) {
      const label = JSON.stringify(binding);
      const odd = { ...row, binding: binding as SecretRow['binding'] };
      const oddAudit = memoryAudit();
      const oddResolver = new SecretResolver({ store: memoryStore([odd]), keyring, aadFor, audit: oddAudit });
      const smtp = { host: MAIL.host, port: MAIL.port, user: MAIL.user };
      for (const call of [
        () => oddResolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
        () => oddResolver.checkHttpUse('monitor-token', 'https://status.example/x', USE, {}),
        () => oddResolver.resolveForSmtp('monitor-token', smtp, USE),
      ]) {
        await expect(call(), label).rejects.toBeInstanceOf(SecretUnreadableError);
      }
      expect(oddAudit.denied, label).toEqual([]);
    }
    // A sound binding without a parameter name (bearer, undefined rather than null) still resolves.
    const loose = { ...row, binding: { ...MONITOR, placement: 'bearer', paramName: undefined } };
    const looseResolver = new SecretResolver({
      store: memoryStore([loose as unknown as SecretRow]),
      keyring,
      aadFor: () => aadFor(row),
    });
    await expect(
      looseResolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
    ).resolves.toMatchObject({ placement: 'bearer', value: 'resolver-value-001' });
    const disabled = new SecretResolver({
      store: { ...memoryStore([row]), enabled: false },
      keyring,
      aadFor,
    });
    expect(disabled.enabled).toBe(false);
    await expect(
      disabled.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretsDisabledError);
    expect(await disabled.getVersion('monitor-token')).toBeNull();
    expect(isSecretError(new SecretNotFoundError('x'))).toBe(true);
    expect(isSecretError(new Error('x'))).toBe(false);
  });

  it('reports a row whose AAD cannot be built as unreadable', async () => {
    for (const thrown of [new TypeError('AAD field contains a control character'), 'x']) {
      const failing = (): string => {
        throw thrown;
      };
      const broken = new SecretResolver({ store, keyring, aadFor: failing, audit });
      const uses = store.uses.length;
      const error = await broken
        .resolveForHttp('monitor-token', 'https://status.example/x', USE, {})
        .catch((e) => e);
      expect(error).toBeInstanceOf(SecretUnreadableError);
      expect((error as Error).cause).toBeUndefined();
      expect(store.uses).toHaveLength(uses);
    }
  });

  it('is disabled without a keyring and then never reads the store', async () => {
    const get = vi.spyOn(store, 'get');
    const noKey = new SecretResolver({ store, keyring: null, aadFor, audit });
    expect(noKey.enabled).toBe(false);
    expect(resolver.enabled).toBe(true);
    for (const attempt of [
      noKey.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
      noKey.resolveForSmtp(
        'monitor-token',
        { host: 'smtp.example.com', port: 587, user: 'k@example.com' },
        USE,
      ),
      noKey.checkHttpUse('monitor-token', 'https://status.example/x', USE, {}),
    ]) {
      const error = await rejection(attempt);
      expect(error).toBeInstanceOf(SecretsDisabledError);
      expect((error as SecretsDisabledError).code).toBe('SECRETS_DISABLED');
    }
    expect(await noKey.getVersion('monitor-token')).toBeNull();
    expect(get).not.toHaveBeenCalled();
    expect(store.uses).toEqual([]);
    expect(audit.denied).toEqual([]);
  });

  it('checks a binding without decrypting (client-attached key guard) and exposes the revision', async () => {
    const open = vi.spyOn(keyring, 'open');
    const use: TestUse = { client: 'monitor', runId: 'run-3', stepId: 's' };
    await resolver.checkHttpUse('monitor-token', 'https://status.example/checks.json', use, {});
    expect(store.uses).toEqual([{ row, use }]);
    await expect(
      resolver.checkHttpUse('monitor-token', 'https://other.example/', USE, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
    expect(audit.denied).toEqual([{ row, target: 'https://other.example/', use: USE }]);
    expect(open).not.toHaveBeenCalled();
    expect((await resolver.getVersion('monitor-token'))?.revision).toBe(1);
    store.rows.set(
      'monitor-token',
      sealRow(keyring, {
        id: row.id,
        ref: 'monitor-token',
        binding: MONITOR,
        value: 'resolver-value-002',
        revision: 2,
      }),
    );
    expect((await resolver.getVersion('monitor-token'))?.revision).toBe(2);
    expect(await resolver.getVersion('missing-key')).toBeNull();
  });

  it('passes a readable-key check without opening the value: a damaged ciphertext is not its business', async () => {
    store.rows.set('monitor-token', { ...row, sealed: 'v2.damaged' });
    await expect(
      resolver.checkHttpUse('monitor-token', 'https://status.example/x', USE, {}),
    ).resolves.toBeUndefined();
    store.rows.set('monitor-token', { ...row, keyId: '0000000000000000' });
    await expect(
      resolver.checkHttpUse('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    expect(store.uses).toHaveLength(1);
  });

  it('tells a re-created secret apart from the deleted one although both start at revision 1', async () => {
    const open = vi.spyOn(keyring, 'open');
    const first = await resolver.getVersion('monitor-token');
    expect(first).toEqual({ id: row.id, revision: 1, binding: MONITOR });
    store.rows.delete('monitor-token');
    expect(await resolver.getVersion('monitor-token')).toBeNull();
    store.rows.set(
      'monitor-token',
      sealRow(keyring, { ref: 'monitor-token', binding: MONITOR, value: 'resolver-value-003' }),
    );
    const second = await resolver.getVersion('monitor-token');
    expect(second?.revision).toBe(1);
    expect(second?.id).not.toBe(first?.id);
    // Metadata only: no decrypt, no use, no audit.
    expect(open).not.toHaveBeenCalled();
    expect(store.uses).toEqual([]);
    expect(audit.denied).toEqual([]);
    expect(Object.keys(second ?? {}).sort()).toEqual(['binding', 'id', 'revision']);
  });

  it('decrypts the very row whose binding it checked (one read)', async () => {
    const spy = vi.spyOn(store, 'get');
    await resolver.resolveForHttp('monitor-token', 'https://status.example/v1/x', USE, {});
    expect(spy).toHaveBeenCalledTimes(1);
    await resolver.resolveForSmtp('monitor-token', { host: 'h', port: 1, user: 'u' }, USE).catch(() => {});
    expect(spy).toHaveBeenCalledTimes(2);
    await resolver.checkHttpUse('monitor-token', 'https://status.example/v1/x', USE, {});
    expect(spy).toHaveBeenCalledTimes(3);
  });

  it('never returns a value from a row other than the one it checked, even if the store changes in between', async () => {
    const evil: HttpSecretBinding = { ...MONITOR, origin: 'https://evil.example' };
    const swapped = sealRow(keyring, { ref: 'monitor-token', binding: evil, value: 'swapped-secret-value' });
    let reads = 0;
    const racing = {
      ...memoryStore(),
      async get() {
        reads += 1;
        return reads === 1 ? row : swapped;
      },
    };
    const guarded = new SecretResolver({ store: racing, keyring, aadFor });
    expect((await guarded.resolveForHttp('monitor-token', 'https://status.example/x', USE, {})).value).toBe(
      'resolver-value-001',
    );
    expect(getResolvedSecretValues()).not.toContain('swapped-secret-value');
    expect(racing.uses).toEqual([{ row, use: USE }]);
  });

  it('refuses a row whose binding was changed in the store: the AAD no longer opens it', async () => {
    const evil: HttpSecretBinding = { ...MONITOR, origin: 'https://evil.example' };
    store.rows.set('monitor-token', { ...row, binding: evil });
    await expect(
      resolver.resolveForHttp('monitor-token', 'https://evil.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    store.rows.set('monitor-token', { ...row, owner: 'someone-else' });
    await expect(
      resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    expect(store.uses).toEqual([]);
  });

  it('opens with the row key id and the AAD of that row', async () => {
    const open = vi.spyOn(keyring, 'open');
    await resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {});
    expect(open).toHaveBeenCalledWith(row.keyId, row.sealed, aadFor(row));
  });

  it('records the use only after the value opened', async () => {
    const order: string[] = [];
    const open = keyring.open.bind(keyring);
    vi.spyOn(keyring, 'open').mockImplementation((...args) => {
      order.push('open');
      return open(...args);
    });
    vi.spyOn(store, 'recordUse').mockImplementation(async () => {
      order.push('recordUse');
    });
    await resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {});
    expect(order).toEqual(['open', 'recordUse']);
    const otherKey = new SecretResolver({ store, keyring: newKeyring(), aadFor });
    await expect(
      otherKey.resolveForHttp('monitor-token', 'https://status.example/x', USE, {}),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    expect(order).toEqual(['open', 'recordUse']);
  });

  it('lets a store or audit failure through and returns no value then', async () => {
    const failing = new Error('store offline');
    vi.spyOn(store, 'recordUse').mockRejectedValueOnce(failing);
    expect(
      await rejection(resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {})),
    ).toBe(failing);
    const auditFailure = new Error('audit offline');
    const broken = new SecretResolver({
      store,
      keyring,
      aadFor,
      audit: {
        useDenied: async () => {
          throw auditFailure;
        },
      },
    });
    expect(await rejection(broken.resolveForHttp('monitor-token', 'https://evil.example/', USE, {}))).toBe(
      auditFailure,
    );
  });

  it('works without an audit sink', async () => {
    const quiet = new SecretResolver({ store, keyring, aadFor });
    await expect(
      quiet.resolveForHttp('monitor-token', 'https://evil.example/', USE, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
  });

  it('does not remember values shorter than 4 characters', async () => {
    store.rows.set('short-one', sealRow(keyring, { ref: 'short-one', binding: MONITOR, value: 'ab3' }));
    store.rows.set('four', sealRow(keyring, { ref: 'four', binding: MONITOR, value: 'abc4' }));
    expect((await resolver.resolveForHttp('short-one', 'https://status.example/x', USE, {})).value).toBe(
      'ab3',
    );
    await resolver.resolveForHttp('four', 'https://status.example/x', USE, {});
    expect(getResolvedSecretValues()).not.toContain('ab3');
    expect(getResolvedSecretValues()).toContain('abc4');
  });

  it('keeps an old value in the redaction set after replace and delete', async () => {
    await resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {});
    store.rows.set(
      'monitor-token',
      sealRow(keyring, {
        id: row.id,
        ref: 'monitor-token',
        binding: MONITOR,
        value: 'resolver-value-new',
        revision: 2,
      }),
    );
    await resolver.resolveForHttp('monitor-token', 'https://status.example/x', USE, {});
    store.rows.delete('monitor-token');
    expect(getResolvedSecretValues()).toEqual(
      expect.arrayContaining(['resolver-value-001', 'resolver-value-new']),
    );
  });

  it('keeps decrypted values out of the process set with rememberValues: false', async () => {
    store.rows.set(
      'not-remembered',
      sealRow(keyring, { ref: 'not-remembered', binding: MONITOR, value: 'resolver-not-remembered-1' }),
    );
    const forgetful = new SecretResolver({ store, keyring, aadFor, audit, rememberValues: false });
    const resolved = await forgetful.resolveForHttp('not-remembered', 'https://status.example/x', USE, {});
    expect(resolved.value).toBe('resolver-not-remembered-1');
    expect(store.uses.map((u) => u.row.ref)).toEqual(['not-remembered']);
    const smtpRow = sealRow(keyring, {
      ref: 'smtp-not-remembered',
      binding: { kind: 'smtp', host: 'mail.example', port: 587, user: 'robot' },
      value: 'smtp-not-remembered-1',
    });
    store.rows.set('smtp-not-remembered', smtpRow);
    const smtp = await forgetful.resolveForSmtp(
      'smtp-not-remembered',
      { host: 'mail.example', port: 587, user: 'robot' },
      USE,
    );
    expect(smtp).toEqual({ value: 'smtp-not-remembered-1' });
    expect(getResolvedSecretValues()).not.toContain('resolver-not-remembered-1');
    expect(getResolvedSecretValues()).not.toContain('smtp-not-remembered-1');
  });

  it('remembers with rememberValues true, and with any value but false (a JavaScript caller)', async () => {
    store.rows.set(
      'remembered-true',
      sealRow(keyring, { ref: 'remembered-true', binding: MONITOR, value: 'resolver-remembered-true-1' }),
    );
    store.rows.set(
      'remembered-null',
      sealRow(keyring, { ref: 'remembered-null', binding: MONITOR, value: 'resolver-remembered-null-1' }),
    );
    const explicit = new SecretResolver({ store, keyring, aadFor, rememberValues: true });
    await explicit.resolveForHttp('remembered-true', 'https://status.example/x', USE, {});
    const loose = new SecretResolver({ store, keyring, aadFor, rememberValues: null as unknown as boolean });
    await loose.resolveForHttp('remembered-null', 'https://status.example/x', USE, {});
    expect(getResolvedSecretValues()).toEqual(
      expect.arrayContaining(['resolver-remembered-true-1', 'resolver-remembered-null-1']),
    );
  });

  it('takes options as a required argument, so a wrapper that forwards three arguments does not compile', () => {
    const wrap = (inner: SecretResolver<TestUse>) => ({
      resolveForHttp: (ref: string, url: string, use: TestUse) =>
        // @ts-expect-error a wrapper must pass options (the hop's redactor) on
        inner.resolveForHttp(ref, url, use),
      checkHttpUse: (ref: string, url: string, use: TestUse) =>
        // @ts-expect-error a wrapper must pass options (the hop's redactor) on
        inner.checkHttpUse(ref, url, use),
    });
    expect(typeof wrap).toBe('function');
    expectTypeOf<Parameters<SecretResolver<TestUse>['resolveForHttp']>>().toEqualTypeOf<
      [string, string, TestUse, ResolveOptions]
    >();
    expectTypeOf<Parameters<SecretResolver<TestUse>['checkHttpUse']>>().toEqualTypeOf<
      [string, string, TestUse, ResolveOptions]
    >();
  });

  it('checks the binding before decrypting: a wrong target on an unreadable secret is a binding error', async () => {
    const otherKey = new SecretResolver({ store, keyring: newKeyring(), aadFor, audit });
    await expect(
      otherKey.resolveForHttp('monitor-token', 'https://evil.example/', USE, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
    await expect(
      otherKey.checkHttpUse('monitor-token', 'https://evil.example/', USE, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
    expect(audit.denied).toHaveLength(2);
  });

  it('audits an SMTP denial as use_denied', async () => {
    const smtpRow = sealRow(keyring, { ref: 'smtp-password', binding: MAIL, value: 'pw-1234' });
    store.rows.set('smtp-password', smtpRow);
    const use: TestUse = { client: 'smtp', runId: 'run-9', stepId: 'mail' };
    await expect(
      resolver.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.other.com', port: 587, user: 'k@example.com' },
        use,
      ),
    ).rejects.toBeInstanceOf(SecretBindingError);
    expect(audit.denied).toEqual([{ row: smtpRow, target: 'smtp://k@example.com@smtp.other.com:587', use }]);
    expect(store.uses).toEqual([]);
  });

  it('treats a kind mismatch as a binding error with a use_denied audit', async () => {
    const smtpRow = sealRow(keyring, { ref: 'smtp-password', binding: MAIL, value: 'pw-1234' });
    store.rows.set('smtp-password', smtpRow);
    const open = vi.spyOn(keyring, 'open');
    const asHttp = await rejection(
      resolver.resolveForHttp('smtp-password', 'https://smtp.example.com/?x=1', USE, {}),
    );
    expect(asHttp).toBeInstanceOf(SecretBindingError);
    expect((asHttp as SecretBindingError).allowed).toBe('smtp · k@example.com@smtp.example.com:587');
    await expect(
      resolver.checkHttpUse('smtp-password', 'https://smtp.example.com/', USE, {}),
    ).rejects.toBeInstanceOf(SecretBindingError);
    const asSmtp = await rejection(
      resolver.resolveForSmtp('monitor-token', { host: 'status.example', port: 587, user: undefined }, USE),
    );
    expect(asSmtp).toBeInstanceOf(SecretBindingError);
    expect((asSmtp as SecretBindingError).target).toBe('smtp://@status.example:587');
    expect(audit.denied.map((d) => [d.row.ref, d.target])).toEqual([
      ['smtp-password', 'https://smtp.example.com/'],
      ['smtp-password', 'https://smtp.example.com/'],
      ['monitor-token', 'smtp://@status.example:587'],
    ]);
    expect(open).not.toHaveBeenCalled();
    expect(store.uses).toEqual([]);
  });

  it('records an SMTP use after the value opened', async () => {
    const smtpRow = sealRow(keyring, { ref: 'smtp-password', binding: MAIL, value: 'pw-1234' });
    store.rows.set('smtp-password', smtpRow);
    const use: TestUse = { client: 'smtp' };
    await resolver.resolveForSmtp(
      'smtp-password',
      { host: 'smtp.example.com.', port: 587, user: 'k@example.com' },
      use,
    );
    expect(store.uses).toEqual([{ row: smtpRow, use }]);
    const otherKey = new SecretResolver({ store, keyring: newKeyring(), aadFor });
    await expect(
      otherKey.resolveForSmtp(
        'smtp-password',
        { host: 'smtp.example.com', port: 587, user: 'k@example.com' },
        use,
      ),
    ).rejects.toBeInstanceOf(SecretUnreadableError);
    expect(store.uses).toHaveLength(1);
  });
});

describe('secret errors', () => {
  it('name the ref, never a value, and are recognised by code', () => {
    const errors = [
      new SecretNotFoundError('api-token'),
      new SecretUnreadableError('api-token'),
      new SecretBindingError('api-token', 'https://evil.example/x', 'http · https://api.example/ · bearer'),
      new SecretsDisabledError(),
    ];
    expect(errors.map((e) => e.code)).toEqual([
      'SECRET_NOT_FOUND',
      'SECRET_UNREADABLE',
      'SECRET_BINDING_MISMATCH',
      'SECRETS_DISABLED',
    ]);
    expect(errors.map((e) => e.name)).toEqual([
      'SecretNotFoundError',
      'SecretUnreadableError',
      'SecretBindingError',
      'SecretsDisabledError',
    ]);
    for (const error of errors) {
      expect(error).toBeInstanceOf(Error);
      expect(isSecretError(error)).toBe(true);
    }
    expect(errors[0]?.message).toBe('Secret `api-token` does not exist.');
    expect(errors[1]?.message).toBe(
      'Secret `api-token` cannot be decrypted with the configured keys; replace its value.',
    );
    expect(errors[2]?.message).toBe(
      'Secret `api-token` does not match the target https://evil.example/x; it may only be sent to http · https://api.example/ · bearer.',
    );
    expect(errors[3]?.message).toBe('The secret vault is disabled (no key is configured).');
  });

  it('recognises secret errors by code, not class', () => {
    expect(isSecretError(Object.assign(new Error('x'), { code: 'SECRET_BINDING_MISMATCH' }))).toBe(true);
    expect(isSecretError(Object.assign(new Error('x'), { code: 'SECRETS_DISABLED' }))).toBe(true);
    expect(isSecretError(Object.assign(new Error('x'), { code: 'SOMETHING_ELSE' }))).toBe(false);
    expect(isSecretError(new SecretsKeyConfigError('APP_SECRETS_KEY must be 32 bytes.'))).toBe(false);
    expect(isSecretError(new Error('x'))).toBe(false);
    expect(new Set(SECRET_ERROR_CODES).size).toBe(SECRET_ERROR_CODES.length);
    for (const code of SECRET_ERROR_CODES) {
      expect(isSecretError(Object.assign(new Error('x'), { code })), code).toBe(true);
    }
    expect(isSecretError(null)).toBe(false);
    expect(isSecretError('SECRET_NOT_FOUND')).toBe(false);
    expect(isSecretError({ code: 'SECRET_NOT_FOUND' })).toBe(false);
  });
});

describe('process redaction set', () => {
  it('shares the redaction set across module copies', () => {
    rememberSecretValue('shared-value-1');
    expect((globalThis as any)[Symbol.for('carnaby.vault.redaction-set.v1')].has('shared-value-1')).toBe(
      true,
    );
  });

  it('keeps the set out of enumeration and cannot be replaced', () => {
    rememberSecretValue('shared-value-2');
    const symbol = Symbol.for('carnaby.vault.redaction-set.v1');
    expect(Object.getOwnPropertySymbols(globalThis).includes(symbol)).toBe(true);
    expect(Object.getOwnPropertyDescriptor(globalThis, symbol)?.enumerable).toBe(false);
    expect(() => {
      (globalThis as any)[symbol] = new Set();
    }).toThrow(TypeError);
    expect(getResolvedSecretValues()).toContain('shared-value-2');
  });

  it('remembers values from 4 characters on and returns a copy', () => {
    rememberSecretValue('xyz');
    rememberSecretValue('wxyz');
    const values = getResolvedSecretValues();
    expect(values).not.toContain('xyz');
    expect(values).toContain('wxyz');
    (values as string[]).length = 0;
    expect(getResolvedSecretValues()).toContain('wxyz');
  });

  it('sanitizes text of every remembered value in every spelling', () => {
    rememberSecretValue('sanitize-me-42');
    const text = `a sanitize-me-42 b ${encodeURIComponent('sanitize-me-42')} c ${Buffer.from('sanitize-me-42').toString('base64')}`;
    const clean = sanitize(text);
    expect(clean).not.toContain('sanitize-me-42');
    expect(clean).not.toContain(Buffer.from('sanitize-me-42').toString('base64'));
    expect(clean).toContain('[REDACTED]');
    expect(sanitize('nothing secret here')).toBe('nothing secret here');
  });
});
