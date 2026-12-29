import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { expect, type APIResponse, type Page } from "@playwright/test";

/** Served by the worker's local fixtures (backend/tests/e2e/fakes.py). */
export const WEAK_HOST = "weak.example.com";
export const HARDENED_HOST = "hardened.example.com";

const stateDir = () => {
  const directory = process.env.E2E_STATE_DIR;
  if (!directory) throw new Error("E2E_STATE_DIR is not set; run the suite through playwright.config.ts");
  return directory;
};

export interface Account {
  email: string;
  password: string;
  name: string;
  organization: string;
}

/** Every test has an organization of its own, so the tests can run in parallel. */
export function newAccount(label: string): Account {
  const id = randomBytes(4).toString("hex");
  return {
    email: `${label}-${id}@example.com`,
    password: `passphrase-${randomBytes(9).toString("hex")}`,
    name: `Test ${label}`,
    organization: `Org ${label} ${id}`,
  };
}

/** The link in the newest message to `email` that opens `route`. */
export async function mailedLink(email: string, route: "/verify-email" | "/reset-password"): Promise<string> {
  let link: string | undefined;
  await expect(() => {
    const directory = path.join(stateDir(), "outbox");
    link = readdirSync(directory)
      .sort()
      .map((name) => readFileSync(path.join(directory, name), "utf8"))
      .filter((message) => message.includes(`To: ${email}`))
      .map((message) => message.replace(/=\r?\n/g, "").replace(/=3D/g, "="))
      .map((message) => /https?:\/\/\S+/.exec(message)?.[0])
      .filter((url) => url !== undefined && new URL(url).pathname === route)
      .at(-1);
    expect(link, `a ${route} message for ${email}`).toBeDefined();
  }).toPass({ timeout: 10_000 });
  return link as string;
}

/**
 * Publish what the user would publish at their DNS provider or on their website.
 * A name can hold several TXT records, so tests that share a hostname do not
 * replace each other's.
 */
export function publish(kind: "dns" | "files", name: string, value: string) {
  const directory = path.join(stateDir(), kind);
  mkdirSync(directory, { recursive: true });
  if (kind === "dns") appendFileSync(path.join(directory, name), `${value}\n`);
  else writeFileSync(path.join(directory, name), value);
}

export async function register(page: Page, account: Account) {
  await page.goto("/register");
  await page.getByLabel("Full name").fill(account.name);
  await page.getByLabel("Work email").fill(account.email);
  await page.getByLabel("Organization name").fill(account.organization);
  await page.getByLabel("Password").fill(account.password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("button", { name: /^Notifications/ })).toBeVisible();
}

export async function verifyEmail(page: Page, account: Account) {
  await page.goto(await mailedLink(account.email, "/verify-email"));
  await page.getByRole("button", { name: /verify|confirm/i }).click();
  await expect(page.getByText("Your email address has been verified.")).toBeVisible();
}

export async function signIn(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

export async function signOut(page: Page, account: Pick<Account, "email">) {
  await page.getByRole("button", { name: account.email }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  // The console keeps its frame and offers the sign-in page.
  await expect(page.getByRole("banner").getByRole("link", { name: "Sign in" })).toBeVisible();
}

/** Add an asset and open its page. */
export async function addAsset(page: Page, hostname: string, name: string) {
  await page.goto("/assets/new");
  await page.getByLabel("Hostname", { exact: true }).fill(hostname);
  await page.getByLabel("Name (optional)").fill(name);
  await page.getByRole("checkbox", { name: /my organization owns this hostname/ }).check();
  await page.getByRole("button", { name: "Add asset" }).click();
  await expect(page).toHaveURL(/\/assets\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { name })).toBeVisible();
}

/** Prove ownership of the asset whose page is open. */
export async function verifyOwnership(page: Page, method: "dns" | "files" = "dns") {
  await page.getByRole("button", { name: "Verify ownership" }).first().click();
  const dialog = page.getByRole("dialog", { name: /^Verify / });
  if (method === "files") await dialog.getByRole("button", { name: /File on the website/ }).click();
  await dialog.getByRole("button", { name: "Issue challenge" }).click();
  const target = await dialog.locator("p", { hasText: /^(Record name|File URL)$/ }).locator("+ p").innerText();
  const value = await dialog.locator("p", { hasText: /^Value$/ }).locator("+ div p").innerText();
  publish(method, method === "dns" ? target : new URL(target).hostname, value);
  await dialog.getByRole("button", { name: "Check now" }).click();
  await expect(dialog.getByText("Verified", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Done" }).click();
}

/** Start an assessment of a verified asset and wait on its page until it has completed. */
export async function runAssessment(page: Page, hostname: string) {
  await page.goto("/website-scans");
  await page.getByRole("button", { name: /assessment/i }).first().click();
  const dialog = page.getByRole("dialog", { name: "Start an assessment" });
  const option = dialog.locator("option", { hasText: hostname });
  await dialog.getByLabel("Primary asset").selectOption(await option.getAttribute("value"));
  await dialog.getByRole("button", { name: "Start assessment" }).click();
  await expect(page).toHaveURL(/\/website-scans\/[0-9a-f-]{36}$/);
  // Offered only once the assessment itself has completed; single check groups complete earlier.
  await expect(page.getByRole("button", { name: "Request report" })).toBeVisible({ timeout: 45_000 });
}

export const idFrom = (page: Page) => new URL(page.url()).pathname.split("/").at(-1) as string;

/** Call the API with the browser's own session, as a script on the page could. */
export async function api(
  page: Page,
  method: "GET" | "POST" | "PATCH" | "DELETE",
  url: string,
  options: { data?: unknown; csrf?: boolean } = {},
): Promise<APIResponse> {
  const cookies = await page.context().cookies();
  const token = cookies.find((cookie) => cookie.name === "cybershield_csrf")?.value ?? "";
  return page.request.fetch(url, {
    method,
    data: options.data,
    headers: options.csrf === false ? {} : { "X-CSRF-Token": token },
  });
}

/** Run the operator command line on the suite's database, answering its prompts. */
export async function operator(args: string[], answers: string[] = []): Promise<string> {
  const environment = JSON.parse(readFileSync(path.join(stateDir(), "environment.json"), "utf8"));
  // A session of its own has no terminal, so the password prompt reads stdin.
  const child = spawn(process.env.E2E_PYTHON as string, ["-W", "ignore", "-m", "app.cli", ...args], {
    cwd: path.join(__dirname, "../../backend"),
    env: { PATH: process.env.PATH, ...environment },
    detached: true,
  });
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  child.stderr.on("data", (chunk) => (output += chunk));
  child.stdin.end(answers.map((answer) => `${answer}\n`).join(""));
  const code = await new Promise((resolve) => child.on("close", resolve));
  expect(code, output).toBe(0);
  return output;
}
