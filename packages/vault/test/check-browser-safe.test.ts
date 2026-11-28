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
  'check-browser-safe.mjs',
);
const base = mkdtempSync(join(tmpdir(), 'check-browser-safe-'));
afterAll(() => rmSync(base, { recursive: true, force: true }));

let counter = 0;
function run(files: Record<string, string>) {
  counter += 1;
  const root = join(base, `case-${counter}`);
  const dir = join(root, 'binding');
  for (const [name, content] of Object.entries(files)) {
    const file = join(dir, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, 'outside.js'), 'export const x = 1;\n');
  const result = spawnSync(process.execPath, [script, dir], { encoding: 'utf8' });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

const CLEAN = { 'a.js': "import { b } from './b.js';\nexport { b };\n", 'b.js': 'export const b = 1;\n' };

describe('check-browser-safe', () => {
  it('passes a clean directory, including comments and strings that mention imports', () => {
    const r = run({
      ...CLEAN,
      'c.js':
        "// import from node:fs\n/** the word import alone is fine */\nexport const s = 'from node:fs';\nexport * from './b.js';\n",
    });
    expect(r.status, r.output).toBe(0);
    expect(r.output).toContain('OK');
  });

  it('fails on a missing or empty directory', () => {
    expect(run({}).status).toBe(1);
  });

  const violations: Array<[string, string]> = [
    ['static node: import', "import fs from 'node:fs';\n"],
    ['side-effect node: import', "import 'node:fs';\n"],
    ['export from node:', "export * from 'node:fs';\n"],
    ['minified export from', 'export*from"node:fs";\n'],
    ['bare package import', "import z from 'zod';\n"],
    ['relative import escaping the directory', "import { x } from '../outside.js';\n"],
    ['quoted dynamic import', "await import('node:fs');\n"],
    ['template literal dynamic import', 'await import(`node:fs`);\n'],
    ['template literal with substitution', ['await import(`./', '$', '{name}.js`);\n'].join('')],
    ['non-literal dynamic import', 'await import(m);\n'],
    ['comment between import and specifier', "import/*x*/'node:os';\n"],
    ['comment inside dynamic import', "await import(/* x */ 'node:os');\n"],
    ['from followed by a comment', "export * from/*x*/'node:os';\n"],
    ['require call', "const fs = require('node:fs');\n"],
    ['non-literal require', 'const fs = require(m);\n'],
    ['import.meta', "const u = new URL('../outside/x.js', import.meta.url);\n"],
    ['getBuiltinModule', "const fs = process.getBuiltinModule('fs');\n"],
    ['createRequire', "import { createRequire } from './b.js';\ncreateRequire(x);\n"],
  ];
  for (const [name, source] of violations)
    it(`fails on ${name}`, () => {
      const r = run({ ...CLEAN, 'bad.js': source });
      expect(r.status, r.output).toBe(1);
      expect(r.output).toContain('bad.js');
    });

  for (const ext of ['mjs', 'cjs']) {
    it(`scans .${ext} files`, () => {
      const r = run({ ...CLEAN, [`bad.${ext}`]: "import 'node:fs';\n" });
      expect(r.status, r.output).toBe(1);
      expect(r.output).toContain(`bad.${ext}`);
    });
  }
});
