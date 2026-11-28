import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { conditions: ['@carnaby/source'] },
  test: {
    projects: ['packages/*'],
  },
});
