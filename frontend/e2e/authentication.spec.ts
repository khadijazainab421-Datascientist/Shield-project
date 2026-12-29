import { expect, test } from "@playwright/test";
import { mailedLink, newAccount, register, signIn, signOut, verifyEmail } from "./support";

test("a visitor without a session is asked to sign in and sees no data", async ({ page }) => {
  await page.goto("/assets");
  await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();
  expect((await page.request.get("/api/v1/assets")).status()).toBe(401);
});

test("register, verify the address, sign out, and sign in again", async ({ page }) => {
  const account = newAccount("signup");
  await register(page, account);
  await verifyEmail(page, account);

  const session = (await page.context().cookies()).find((cookie) => cookie.name === "cybershield_session");
  expect(session).toMatchObject({ httpOnly: true, sameSite: "Lax" });

  await page.goto("/");
  await signOut(page, account);
  // The old cookie is worthless, not merely removed from the browser.
  await page.context().addCookies([session!]);
  expect((await page.request.get("/api/v1/auth/me")).status()).toBe(401);
  await page.context().clearCookies();

  await signIn(page, account.email, "not-the-right-passphrase");
  await expect(page.locator("form").getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);

  await signIn(page, account.email, account.password);
  await expect(page.getByRole("button", { name: account.email })).toBeVisible();
});

test("a forgotten password is reset through the mailed link, which works once", async ({ page }) => {
  const account = newAccount("reset");
  await register(page, account);
  await signOut(page, account);

  await page.goto("/login");
  await page.getByRole("link", { name: "Forgot your password?" }).click();
  await expect(page).toHaveURL(/\/forgot-password$/);
  await page.getByLabel("Email").fill(account.email);
  await page.getByRole("button", { name: "Send reset link" }).click();
  const link = await mailedLink(account.email, "/reset-password");

  const replacement = `${account.password}-new`;
  const choose = async (password: string) => {
    await page.goto(link);
    await page.getByLabel("New password", { exact: true }).fill(password);
    await page.getByLabel("Confirm new password").fill(password);
    await page.getByRole("button", { name: "Reset password" }).click();
  };
  await choose(replacement);
  await expect(page.getByRole("button", { name: "Reset password" })).toBeHidden();

  await signIn(page, account.email, account.password);
  await expect(page.locator("form").getByRole("alert")).toBeVisible();
  await signIn(page, account.email, replacement);
  await expect(page.getByRole("button", { name: account.email })).toBeVisible();
  await signOut(page, account);

  await choose(`${replacement}-again`);
  await expect(page.locator("form").getByRole("alert")).toBeVisible();
});
