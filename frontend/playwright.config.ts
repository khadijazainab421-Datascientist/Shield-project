import { existsSync } from "node:fs";
import path from "node:path";
import { defineConfig, devices } from "@playwright/test";

// Browser tests against the real console build, API, worker, PostgreSQL, and
// Redis (frontend/README.md, "Browser tests"). `backend/tests/e2e/stack.py`
// starts everything behind the console on disposable services.
const frontend = __dirname;
const backend = path.join(frontend, "../backend");
const venv = path.join(backend, ".venv/bin/python");
const python = process.env.E2E_PYTHON ?? (existsSync(venv) ? venv : "python");

// The API uses its default port, so the rewrites of a build that this suite
// leaves in `.next` are the ones that `npm start` expects.
const apiPort = Number(process.env.E2E_API_PORT ?? 8000);
const port = Number(process.env.E2E_PORT ?? 3100);
const baseURL = `http://127.0.0.1:${port}`;

// The helpers read the outbox and publish DNS records in this directory.
process.env.E2E_STATE_DIR ??= path.join(frontend, "e2e/.state");
process.env.E2E_PYTHON = python;

// A preinstalled browser can be named instead of the one Playwright downloads.
const executablePath = process.env.E2E_CHROMIUM || undefined;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  // A flaky test is a defect here, so nothing is retried.
  retries: 0,
  workers: process.env.CI ? 2 : 4,
  timeout: 90_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], launchOptions: { executablePath } } }],
  webServer: [
    {
      command: `"${python}" -m tests.e2e.stack --port ${apiPort}`,
      cwd: backend,
      url: `http://127.0.0.1:${apiPort}/health/ready`,
      env: { E2E_BASE_URL: baseURL },
      // Never adopt a running API: it could be the development one.
      reuseExistingServer: false,
      gracefulShutdown: { signal: "SIGTERM", timeout: 20_000 },
      timeout: 90_000,
    },
    {
      command: `npm run build && npx next start --hostname 127.0.0.1 --port ${port}`,
      url: `${baseURL}/login`,
      env: { BACKEND_URL: `http://127.0.0.1:${apiPort}`, NEXT_TELEMETRY_DISABLED: "1" },
      reuseExistingServer: false,
      timeout: 180_000,
    },
  ],
});
