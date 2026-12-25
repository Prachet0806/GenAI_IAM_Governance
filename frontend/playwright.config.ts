import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.E2E_PORT ?? 3100);
const apiPort = port + 1;
const baseURL = `http://localhost:${port}`; // Next.js turns 127.0.0.1 into this, and the sign-in cookies must match
export const e2eAuthSecret = "iam-governance-browser-tests-only-secret-change-this-value";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  // The dev server compiles each page on its first visit, which takes longer than the default 5 s on a slow machine.
  timeout: 60_000,
  expect: { timeout: 20_000 },
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: "list",
  use: { baseURL, trace: "retain-on-failure", ...devices["Desktop Chrome"] },
  webServer: [{
    command: `pnpm dev --hostname 127.0.0.1 --port ${port}`,
    url: baseURL,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    env: { AUTH_SECRET: e2eAuthSecret, AUTH_OIDC_ISSUER: `http://127.0.0.1:${apiPort}/demo-sign-in`, AUTH_CLIENT_ID: "demo", AUTH_CLIENT_SECRET: "demo", AUTH_URL: baseURL, IAM_API_BASE_URL: `http://127.0.0.1:${apiPort}`, FRONTEND_ORIGIN: baseURL },
  }, {
    // The real API on demo data; only governance.spec.ts reaches it, the other tests answer their own requests.
    command: `"${process.env.PYTHON ?? "python"}" -m tests.governance_demo ${apiPort}`,
    cwd: "..",
    url: `http://127.0.0.1:${apiPort}/openapi.json`,
    reuseExistingServer: false, // its data changes as the tests run
    timeout: 120_000,
  }],
});
