import { readdirSync } from 'node:fs';
import { defineConfig } from 'vitest/config';

// Workspace packages resolve to their sources (the `@carnaby/source` export condition), so a package's tests run
// against the current code of the packages it depends on, with nothing built. Vitest resolves test modules as SSR,
// and a project inherits this file only with `extends: true`.
const conditions = ['@carnaby/source'];

export default defineConfig({
  ssr: { resolve: { conditions } },
  test: {
    projects: readdirSync(new URL('./packages', import.meta.url), { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map(({ name }) => ({ extends: true, test: { name: `@carnaby/${name}`, root: `packages/${name}` } })),
  },
});
