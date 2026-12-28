// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    pool: 'threads',
    poolOptions: {
      threads: {
        singleThread: true,
      },
    },
    isolate: false,
    include: ['tests/**/*.test.ts', 'tests/**/*.unit.ts'],
    exclude: ['tests/integration/**', 'tests/chaos/**', 'tests/docsDrift.unit.ts'],
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});
