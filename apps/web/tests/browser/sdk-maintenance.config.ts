import { defineConfig } from '@playwright/test';

// The SDK fixtures intercept both origins; no web or API server is required.
export default defineConfig({
  testDir: '.',
  testMatch: '**/sdk-{modal-top-layer,wallet-picker,request-lifecycle}.spec.ts',
  fullyParallel: true,
  workers: 4,
  retries: process.env.CI ? 1 : 0,
  reporter: 'list',
  timeout: 20_000,
  use: { actionTimeout: 5_000 },
  expect: { timeout: 5_000 },
  projects: (['chromium', 'firefox', 'webkit'] as const).map(browserName => ({
    name: browserName,
    use: { browserName },
  })),
});
