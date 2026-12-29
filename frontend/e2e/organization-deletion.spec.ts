import { expect, test } from "@playwright/test";
import { WEAK_HOST, addAsset, api, newAccount, operator, register, signIn } from "./support";

test("the owner deletes the organization, and nobody can sign in to it again", async ({ page, browser }) => {
  const owner = newAccount("leaving");
  await register(page, owner);
  await addAsset(page, WEAK_HOST, "Doomed asset");
  const { slug } = await (await api(page, "GET", "/api/v1/organizations/current")).json();

  const context = await browser.newContext();
  const elsewhere = await context.newPage();
  await signIn(elsewhere, owner.email, owner.password);
  await expect(elsewhere.getByRole("button", { name: owner.email })).toBeVisible();

  await page.goto("/settings");
  await page.getByRole("button", { name: "Organization" }).click();
  await page.getByRole("button", { name: "Delete organization" }).click();
  const dialog = page.getByRole("dialog", { name: `Delete ${owner.organization}?` });
  const confirm = dialog.getByRole("button", { name: "Delete organization" });
  await expect(confirm).toBeDisabled();

  await dialog.getByLabel(`Type ${slug} to confirm`).fill("something-else");
  await dialog.getByLabel("Your password").fill(owner.password);
  await expect(confirm).toBeDisabled();

  await dialog.getByLabel(`Type ${slug} to confirm`).fill(slug);
  await dialog.getByLabel("Your password").fill("not-the-right-passphrase");
  await confirm.click();
  await expect(dialog.getByLabel("Your password")).toHaveValue("");
  expect((await api(page, "GET", "/api/v1/auth/me")).status()).toBe(200);

  await dialog.getByLabel("Your password").fill(owner.password);
  await confirm.click();
  await expect(page.getByRole("main").getByRole("status")).toContainText("scheduled for deletion");
  await expect(page.getByRole("banner").getByRole("link", { name: "Sign in" })).toBeVisible();

  expect((await api(elsewhere, "GET", "/api/v1/assets")).status()).toBe(401);
  await context.close();
  await signIn(page, owner.email, owner.password);
  await expect(page.locator("form").getByRole("alert")).toBeVisible();

  // The operator's purge then erases the rows.
  expect(await operator(["organizations", "purge"])).toContain(`Purged ${slug}`);
});
