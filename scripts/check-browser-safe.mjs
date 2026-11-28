// Fails when the built browser-safe module (dist/binding) imports anything outside itself or any `node:` module.
// The scan is deliberately crude and fails closed: a dynamic import or require whose specifier is not a plain
// string literal, `import.meta`, `getBuiltinModule` and `createRequire` are all reported.
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dir = resolve(process.argv[2] ?? join(root, 'packages', 'vault', 'dist', 'binding'));

function walk(d) {
  return readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(d, e.name)) : /\.(?:js|mjs|cjs)$/.test(e.name) ? [join(d, e.name)] : [],
  );
}

/** Index of the first character after whitespace and comments, starting at `i`. */
function skipTrivia(s, i) {
  for (;;) {
    while (i < s.length && /\s/.test(s[i])) i += 1;
    if (s.startsWith('/*', i)) {
      const end = s.indexOf('*/', i + 2);
      i = end === -1 ? s.length : end + 2;
    } else if (s.startsWith('//', i)) {
      const end = s.indexOf('\n', i);
      i = end === -1 ? s.length : end + 1;
    } else {
      return i;
    }
  }
}

const QUOTES = new Set(['"', "'", '`']);

/** Reads a quoted specifier at `i`; returns { spec } or { error }. */
function readSpecifier(s, i) {
  const quote = s[i];
  let j = i + 1;
  while (j < s.length && s[j] !== quote && s[j] !== '\\') j += 1;
  if (s[j] !== quote) return { error: 'specifier with an escape or without an end' };
  const spec = s.slice(i + 1, j);
  if (quote === '`' && spec.includes('${')) return { error: 'template literal with a substitution' };
  return { spec };
}

function scan(source) {
  const specs = [];
  const errors = [];
  const found = (i, label) => {
    const at = skipTrivia(source, i);
    if (!QUOTES.has(source[at])) return false;
    const r = readSpecifier(source, at);
    if (r.error) errors.push(`${label}: ${r.error}`);
    else specs.push(r.spec);
    return true;
  };
  for (const m of source.matchAll(/\bimport\b/g)) {
    const after = m.index + m[0].length;
    const at = skipTrivia(source, after);
    if (source[at] === '(') {
      if (!found(at + 1, 'dynamic import')) errors.push('dynamic import with a non-literal specifier');
    } else if (source[at] === '.') {
      errors.push('import.meta');
    } else {
      found(after, 'import');
    }
  }
  for (const m of source.matchAll(/\brequire\b/g)) {
    const at = skipTrivia(source, m.index + m[0].length);
    if (source[at] === '(' && !found(at + 1, 'require')) errors.push('require with a non-literal specifier');
  }
  for (const m of source.matchAll(/\bfrom\b/g)) found(m.index + m[0].length, 'from');
  for (const word of ['getBuiltinModule', 'createRequire']) {
    if (new RegExp(`\\b${word}\\b`).test(source)) errors.push(word);
  }
  return { specs, errors };
}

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
  const name = relative(root, file);
  const { specs, errors } = scan(readFileSync(file, 'utf8'));
  for (const error of errors) problems.push(`${name}: ${error}`);
  for (const spec of specs) {
    if (spec.startsWith('node:')) {
      problems.push(`${name}: imports ${spec}`);
    } else if (spec.startsWith('.')) {
      const target = resolve(dirname(file), spec);
      if (target !== dir && !target.startsWith(dir + sep)) {
        problems.push(`${name}: imports ${spec}, outside the checked directory`);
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
