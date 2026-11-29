// Fails when a declaration file reachable from the built entry (packages/safe-fetch/dist/index.d.ts by default)
// imports `undici`: the public types must not depend on it. Relative imports are followed through the `.d.ts`
// graph; one that does not resolve to a declaration file fails the check, so the walk never stops short.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const entry = resolve(process.argv[2] ?? join(root, 'packages', 'safe-fetch', 'dist', 'index.d.ts'));
const FORBIDDEN = 'undici';

/** Every module specifier of a declaration file: `from`, `import`, `import()`, `require()` and type references. */
function specifiers(source) {
  const patterns = [
    /\bfrom\s*(['"])([^'"]*)\1/g,
    /\bimport\s*(['"])([^'"]*)\1/g,
    /\bimport\s*\(\s*(['"])([^'"]*)\1/g,
    /\brequire\s*\(\s*(['"])([^'"]*)\1/g,
    /<reference\s+(?:types|path)\s*=\s*(['"])([^'"]*)\1/g,
  ];
  return patterns.flatMap((pattern) => [...source.matchAll(pattern)].map((m) => m[2]));
}

/** The declaration file a relative specifier points at, or null. */
function declarationFor(from, spec) {
  const target = resolve(dirname(from), spec);
  const candidates = [
    target.replace(/\.(?:ts|js|mts|mjs|cts|cjs)$/, '.d.ts'),
    `${target}.d.ts`,
    join(target, 'index.d.ts'),
  ];
  if (target.endsWith('.d.ts')) candidates.unshift(target);
  return candidates.find((c) => existsSync(c)) ?? null;
}

if (!existsSync(entry)) {
  console.error(`check-public-types: ${relative(root, entry)} not found (build first)`);
  process.exit(1);
}

const problems = [];
const seen = new Set();
const queue = [entry];
while (queue.length > 0) {
  const file = queue.shift();
  if (seen.has(file)) continue;
  seen.add(file);
  const name = relative(root, file);
  for (const spec of specifiers(readFileSync(file, 'utf8'))) {
    if (spec === FORBIDDEN || spec.startsWith(`${FORBIDDEN}/`)) {
      problems.push(`${name}: imports ${spec}`);
    } else if (spec.startsWith('.')) {
      const next = declarationFor(file, spec);
      if (next) queue.push(next);
      else problems.push(`${name}: ${spec} does not resolve to a declaration file`);
    }
  }
}
if (problems.length > 0) {
  console.error(`check-public-types: FAILED\n${problems.map((p) => `  ${p}`).join('\n')}`);
  process.exit(1);
}
console.log(`check-public-types: OK (${seen.size} declaration files from ${relative(root, entry)})`);
