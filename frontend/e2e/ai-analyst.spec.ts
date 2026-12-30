import { expect, test } from "@playwright/test";
import { WEAK_HOST, addAsset, newAccount, register, runAssessment, verifyEmail, verifyOwnership } from "./support";

// The suite's worker answers in place of the AI service (backend/tests/e2e/worker.py).
test("the findings of an assessment are explained and lead to the finding", async ({ page }) => {
  const account = newAccount("analyst");
  await register(page, account);
  await verifyEmail(page, account);
  await addAsset(page, WEAK_HOST, "Weak site");
  await verifyOwnership(page);
  await runAssessment(page, WEAK_HOST);

  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "AI Security Analyst" }).click();
  await expect(page.getByText("Nothing has been explained yet")).toBeVisible();
  await page.getByRole("button", { name: "Explain findings" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Explain findings" });
  await expect(dialog).toContainText("sent to Anthropic");
  const option = dialog.locator("option", { hasText: WEAK_HOST });
  await dialog.getByLabel("Assessment").selectOption(await option.getAttribute("value"));
  await dialog.getByRole("button", { name: "Explain findings" }).click();
  await expect(dialog).toBeHidden();

  await expect(page.getByText("The site works, but some protections are missing.")).toBeVisible({ timeout: 30_000 });
  const first = page.getByRole("list", { name: "Findings in the order to fix them" }).getByRole("link").first();
  const title = await first.innerText();
  await first.click();
  await expect(page).toHaveURL(/\/vulnerabilities\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { name: title }).first()).toBeVisible();
});
