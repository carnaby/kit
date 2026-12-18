import { describe, expect, it } from 'vitest';
import {
  formatSecretHint,
  SECRET_HINT_LENGTH,
  SECRET_HINT_MIN_VALUE,
  secretHint,
} from '../src/binding/index.ts';
import * as main from '../src/index.ts';

const H = { kind: 'http', placement: 'header' } as const;
const NOT_FOUR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^formatSecretHint: /),
});

describe('secretHint', () => {
  it('is exported from the main entry too, with its limits', () => {
    expect(main.secretHint).toBe(secretHint);
    expect(main.formatSecretHint).toBe(formatSecretHint);
    expect(SECRET_HINT_LENGTH).toBe(4);
    expect(SECRET_HINT_MIN_VALUE).toBe(20);
  });

  it('returns the last four code points of a long http value', () => {
    expect(secretHint(`${'k'.repeat(16)}a3f9`, H)).toBe('a3f9');
    // An HTTP value is printable ASCII, so a value with an emoji never gets a hint.
    expect(secretHint(`${'k'.repeat(16)}ab😀😀`, H)).toBeNull();
    expect(secretHint(`${'k'.repeat(40)}wxyz`, { kind: 'http', placement: 'query' })).toBe('wxyz');
    expect(secretHint(`${'k'.repeat(40)}wxyz`, { kind: 'http', placement: 'bearer' })).toBe('wxyz');
  });

  it('needs at least 20 characters', () => {
    expect(secretHint('k'.repeat(19), H)).toBeNull();
    expect(secretHint('k'.repeat(20), H)).toBe('kkkk');
  });

  it('never hints an smtp password', () => {
    expect(secretHint('p'.repeat(64), { kind: 'smtp' })).toBeNull();
  });

  it('never hints a value the binding would refuse', () => {
    expect(secretHint(`${'k'.repeat(30)}\n`, H)).toBeNull();
    expect(secretHint('k'.repeat(4097), H)).toBeNull();
    expect(secretHint(`Bearer ${'k'.repeat(30)}`, { kind: 'http', placement: 'bearer' })).toBeNull();
  });
});

describe('formatSecretHint', () => {
  it('puts an ellipsis before the hint', () => {
    expect(formatSecretHint('a3f9')).toBe('…a3f9');
    expect(formatSecretHint('    ')).toBe('…    ');
  });

  it('refuses anything but four printable ASCII characters', () => {
    const lone = String.fromCharCode(0xd800);
    const rlo = String.fromCharCode(0x202e);
    const nl = String.fromCharCode(10);
    const tab = String.fromCharCode(9);
    for (const hint of [
      '',
      'abc',
      'abcde',
      `${lone}abc`,
      `ab${lone}`,
      42 as unknown as string,
      'ab😀😀',
      'žluť',
      nl.repeat(4),
      `ab${tab}c`,
      rlo.repeat(4),
      `abc${String.fromCharCode(0x7f)}`,
    ]) {
      expect(() => formatSecretHint(hint)).toThrow(NOT_FOUR);
    }
  });
});
