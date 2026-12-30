import { defineConfig } from "@playwright/test";

// Every test file gets its own kaled with its own data directory, see e2e/kale.ts.
export default defineConfig({
  testDir: "e2e",
  // Scenarios play in minutes of house time, sped up. Slow machines need some patience.
  timeout: 150_000,
  expect: { timeout: 15_000 },
  workers: process.env.CI ? 2 : 3,
  forbidOnly: true,
  retries: 0,
  reporter: [["list"]],
  outputDir: "test-results",
  use: {
    viewport: { width: 1440, height: 900 },
    locale: "tr-TR",
    timezoneId: "America/New_York",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
});
