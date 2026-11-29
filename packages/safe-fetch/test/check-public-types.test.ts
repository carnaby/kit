import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';

const script = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  'scripts',
  'check-public-types.mjs',
);
const base = mkdtempSync(join(tmpdir(), 'check-public-types-'));
afterAll(() => rmSync(base, { recursive: true, force: true }));

let counter = 0;
function run(files: Record<string, string>) {
  counter += 1;
  const dir = join(base, `case-${counter}`);
  mkdirSync(dir, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    const file = join(dir, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  const result = spawnSync(process.execPath, [script, join(dir, 'index.d.ts')], { encoding: 'utf8' });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

const CLEAN = {
  'index.d.ts': "export { a } from './a.ts';\nexport type { B } from './b.js';\n",
  'a.d.ts': "import type { LookupAddress } from 'node:dns';\nexport declare const a: LookupAddress;\n",
  'b.d.ts': 'export interface B { x: number }\n',
};

describe('check-public-types', () => {
  it('passes a graph without undici, and ignores a file the entry does not reach', () => {
    const r = run({
      ...CLEAN,
      'internal.d.ts': "import { Agent } from 'undici';\nexport declare const x: Agent;\n",
    });
    expect(r.status, r.output).toBe(0);
    expect(r.output).toContain('OK (3 declaration files');
  });

  it('fails on undici imported by a file the entry reaches, in any form', () => {
    const forms = [
      "import { type Dispatcher } from 'undici';\nexport declare const b: Dispatcher;\n",
      "export type { Dispatcher } from 'undici';\n",
      "export declare const b: import('undici').Dispatcher;\n",
      "import type { Dispatcher } from 'undici/types/dispatcher';\nexport declare const b: Dispatcher;\n",
      '/// <reference types="undici" />\nexport {};\n',
    ];
    for (const form of forms) {
      const r = run({ ...CLEAN, 'b.d.ts': form });
      expect(r.status, form).toBe(1);
      expect(r.output).toContain('b.d.ts: imports undici');
    }
  });

  it('fails on a relative import without a declaration file, and on a missing entry', () => {
    const r = run({ ...CLEAN, 'b.d.ts': "export * from './gone.ts';\n" });
    expect(r.status).toBe(1);
    expect(r.output).toContain('does not resolve');
    expect(run({}).status).toBe(1);
  });
});
