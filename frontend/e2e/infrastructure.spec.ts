import { expect, test } from "@playwright/test";
import { WEAK_HOST, addAsset, newAccount, register, runAssessment, verifyEmail, verifyOwnership } from "./support";

test("the server behind an asset appears once the asset is assessed", async ({ page }) => {
  const account = newAccount("infrastructure");
  await register(page, account);
  await verifyEmail(page, account);
  await addAsset(page, WEAK_HOST, "Weak site");
  await verifyOwnership(page);

  const open = () =>
    page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Infrastructure" }).click();
  await open();
  await expect(page.getByText(/not assessed yet/)).toBeVisible();

  await runAssessment(page, WEAK_HOST);
  await open();
  await expect(page.getByText("443 open")).toBeVisible();
  await expect(page.getByText("127.0.0.1")).toBeVisible();
  await expect(page.getByText(/^Valid until/)).toBeVisible();
});
