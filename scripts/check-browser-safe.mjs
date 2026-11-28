// Fails when the built browser-safe module (dist/binding) imports anything outside itself or any `node:` module.
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dir = resolve(process.argv[2] ?? join(root, 'packages', 'vault', 'dist', 'binding'));

function walk(d) {
  return readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith('.js') ? [join(d, e.name)] : [],
  );
}

const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"])([^'"]+)\1/g;
const problems = [];
let files;
try {
  files = walk(dir);
} catch {
  console.error(`check-browser-safe: ${relative(root, dir)} not found (build first)`);
  process.exit(1);
}
if (files.length === 0) {
  console.error(`check-browser-safe: no .js files in ${relative(root, dir)}`);
  process.exit(1);
}
for (const file of files) {
  const source = readFileSync(file, 'utf8');
  for (const match of source.matchAll(SPECIFIER)) {
    const spec = match[2];
    const name = relative(root, file);
    if (spec.startsWith('node:')) {
      problems.push(`${name}: imports ${spec}`);
    } else if (spec.startsWith('.')) {
      const target = resolve(dirname(file), spec);
      if (target !== dir && !target.startsWith(dir + sep)) {
        problems.push(`${name}: imports ${spec}, outside dist/binding`);
      }
    } else {
      problems.push(`${name}: imports package ${spec}`);
    }
  }
}
if (problems.length > 0) {
  console.error(`check-browser-safe: FAILED\n${problems.map((p) => `  ${p}`).join('\n')}`);
  process.exit(1);
}
console.log(`check-browser-safe: OK (${files.length} files in ${relative(root, dir)})`);
