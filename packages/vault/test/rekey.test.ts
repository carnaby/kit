import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  Keyring,
  REKEY_UNREADABLE_REASONS,
  rekeyRows,
  type SecretBinding,
  type SecretRow,
} from '../src/index.ts';
import { aadFor, KEY_ID_LABEL, sealRow } from './helpers.ts';

const HTTP: SecretBinding = {
  kind: 'http',
  origin: 'https://api.example',
  pathPrefix: '/',
  placement: 'bearer',
  paramName: null,
};

const oldKey = randomBytes(32);
const newKey = randomBytes(32);
const oldRing = new Keyring({ current: oldKey, keyIdLabel: KEY_ID_LABEL });
const newRing = new Keyring({ current: newKey, previous: [oldKey], keyIdLabel: KEY_ID_LABEL });

describe('rekeyRows', () => {
  it('rotates rows sealed with a previous key and reports the unreadable ones by id', () => {
    const good = sealRow(oldRing, { ref: 'good', binding: HTTP, value: 'value-of-good' });
    const lostKey = new Keyring({ current: randomBytes(32), keyIdLabel: KEY_ID_LABEL });
    const lost = sealRow(lostKey, { ref: 'lost', binding: HTTP, value: 'value-of-lost' });

    const result = rekeyRows([good, lost], newRing, aadFor);
    expect(result.unreadable).toEqual([{ id: lost.id, keyId: lost.keyId, reason: 'unknown_key' }]);
    expect(result.updated).toHaveLength(1);
    const [updated] = result.updated;
    expect(updated?.id).toBe(good.id);
    expect(updated?.fromKeyId).toBe(oldRing.currentKeyId);
    expect(updated?.keyId).toBe(newRing.currentKeyId);
    expect(Object.keys(updated ?? {}).sort()).toEqual(['fromKeyId', 'id', 'keyId', 'sealed']);
    expect(JSON.stringify(result)).not.toContain('value-of-');

    // Applying the update and running again: nothing left but the lost row.
    const applied: SecretRow = { ...good, keyId: updated?.keyId ?? '', sealed: updated?.sealed ?? '' };
    expect(rekeyRows([applied, lost], newRing, aadFor)).toEqual({
      updated: [],
      unreadable: [{ id: lost.id, keyId: lost.keyId, reason: 'unknown_key' }],
    });
  });

  it('opens a rotated row only with its original AAD and only with the new key', () => {
    const row = sealRow(oldRing, { ref: 'r', binding: HTTP, value: 'secret-value-1' });
    const [updated] = rekeyRows([row], newRing, aadFor).updated;
    if (!updated) throw new Error('expected an update');
    expect(newRing.open(updated.keyId, updated.sealed, aadFor(row))).toBe('secret-value-1');
    expect(newRing.open(updated.keyId, updated.sealed, aadFor({ ...row, ref: 'other' }))).toBeNull();
    expect(oldRing.open(oldRing.currentKeyId, updated.sealed, aadFor(row))).toBeNull();
    expect(updated.sealed).not.toBe(row.sealed);
  });

  it('skips rows already sealed with the current key', () => {
    const row = sealRow(newRing, { ref: 'current', binding: HTTP, value: 'secret-value-2' });
    expect(rekeyRows([row], newRing, aadFor)).toEqual({ updated: [], unreadable: [] });
  });

  it('treats a row whose AAD no longer matches as unreadable', () => {
    const row = sealRow(oldRing, { ref: 'r', binding: HTTP, value: 'secret-value-3' });
    const moved = { ...row, ref: 'moved' };
    expect(rekeyRows([moved], newRing, aadFor)).toEqual({
      updated: [],
      unreadable: [{ id: row.id, keyId: row.keyId, reason: 'not_openable' }],
    });
  });

  it('counts a row whose sealed value is not a string as not_openable and goes on', () => {
    const first = sealRow(oldRing, { ref: 'first', binding: HTTP, value: 'secret-value-9' });
    const blob = sealRow(oldRing, { ref: 'blob', binding: HTTP, value: 'secret-value-10' });
    // A BLOB read back from a non-STRICT SQLite TEXT column comes back as bytes.
    const odd = { ...blob, sealed: new TextEncoder().encode(blob.sealed) as unknown as string };

    const result = rekeyRows([odd, first], newRing, aadFor);
    expect(result.updated.map((u) => u.id)).toEqual([first.id]);
    expect(result.unreadable).toEqual([{ id: blob.id, keyId: blob.keyId, reason: 'not_openable' }]);
  });

  it('counts a row whose AAD cannot be built as bad_row and goes on', () => {
    const first = sealRow(oldRing, { ref: 'first', binding: HTTP, value: 'secret-value-4' });
    const last = sealRow(oldRing, { ref: 'last', binding: HTTP, value: 'secret-value-5' });
    const broken = {
      ...sealRow(oldRing, { ref: 'x', binding: HTTP, value: 'secret-value-6' }),
      ref: 'a\u0001b',
    };

    const result = rekeyRows([first, broken, last], newRing, aadFor);
    expect(result.updated.map((u) => [u.id, u.fromKeyId])).toEqual([
      [first.id, oldRing.currentKeyId],
      [last.id, oldRing.currentKeyId],
    ]);
    expect(result.unreadable).toEqual([{ id: broken.id, keyId: broken.keyId, reason: 'bad_row' }]);
  });

  it('counts a non-Error thrown by aadFor as bad_row', () => {
    const row = sealRow(oldRing, { ref: 'r', binding: HTTP, value: 'secret-value-7' });
    for (const thrown of ['x', undefined]) {
      const failing = (): string => {
        throw thrown;
      };
      expect(rekeyRows([row], newRing, failing).unreadable).toEqual([
        { id: row.id, keyId: row.keyId, reason: 'bad_row' },
      ]);
    }
  });

  it('reports an unknown key without building the AAD', () => {
    const lostKey = new Keyring({ current: randomBytes(32), keyIdLabel: KEY_ID_LABEL });
    const row = sealRow(lostKey, { ref: 'r', binding: HTTP, value: 'secret-value-8' });
    const failing = (): string => {
      throw new Error('must not be called');
    };
    expect(rekeyRows([row], newRing, failing).unreadable).toEqual([
      { id: row.id, keyId: row.keyId, reason: 'unknown_key' },
    ]);
  });

  it('does not call aadFor for rows it skips', () => {
    const row = sealRow(newRing, { ref: 'current', binding: HTTP, value: 'secret-value-5' });
    const failing = (): string => {
      throw new Error('must not be called');
    };
    expect(rekeyRows([row], newRing, failing)).toEqual({ updated: [], unreadable: [] });
  });

  it('exports the exact list of unreadable reasons, without duplicates', () => {
    expect(REKEY_UNREADABLE_REASONS).toEqual(['unknown_key', 'not_openable', 'bad_row']);
    expect(new Set(REKEY_UNREADABLE_REASONS).size).toBe(REKEY_UNREADABLE_REASONS.length);
  });
});
