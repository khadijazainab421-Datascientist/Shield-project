import { expect, test } from "@playwright/test";
import { WEAK_HOST, addAsset, newAccount, register, runAssessment, verifyEmail, verifyOwnership } from "./support";

test("the assessments of an asset are scheduled, compared, and unscheduled", async ({ page }) => {
  const account = newAccount("monitoring");
  await register(page, account);
  await verifyEmail(page, account);
  await addAsset(page, WEAK_HOST, "Weak site");
  await verifyOwnership(page);
  await runAssessment(page, WEAK_HOST);
  await runAssessment(page, WEAK_HOST);

  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Monitoring" }).click();
  await expect(page.getByText("Nothing is scheduled")).toBeVisible();
  await page.getByRole("button", { name: "Schedule assessments" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Schedule assessments" });
  await dialog.getByLabel("Asset").selectOption({ label: WEAK_HOST });
  await dialog.getByLabel("How often").selectOption("daily");
  await dialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(dialog).toBeHidden();

  const table = page.getByRole("table", { name: "Schedules" });
  await expect(table).toContainText("Every day");
  // The second assessment found what the first one did.
  await expect(table).toContainText("No changes");

  await page.getByRole("button", { name: `Remove the schedule of ${WEAK_HOST}` }).click();
  await page.getByRole("button", { name: "Remove schedule", exact: true }).click();
  await expect(page.getByText("Nothing is scheduled")).toBeVisible();
});
