import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import {
  HARDENED_HOST,
  WEAK_HOST,
  addAsset,
  api,
  idFrom,
  newAccount,
  register,
  runAssessment,
  verifyEmail,
  verifyOwnership,
} from "./support";

const HEADER_FINDING = /Content-Security-Policy|Strict-Transport-Security/;

test("from an asset to a triaged finding and a downloaded report", async ({ page }) => {
  const account = newAccount("workflow");
  await register(page, account);
  await verifyEmail(page, account);

  let assetId = "";
  await test.step("ownership is refused until the DNS record is published", async () => {
    await addAsset(page, WEAK_HOST, "Weak site");
    assetId = idFrom(page);
    const refused = await api(page, "POST", "/api/v1/scans", { data: { asset_id: assetId } });
    expect(refused.ok()).toBe(false);

    await page.getByRole("button", { name: "Verify ownership" }).first().click();
    const dialog = page.getByRole("dialog", { name: `Verify ${WEAK_HOST}` });
    await dialog.getByRole("button", { name: "Issue challenge" }).click();
    await dialog.getByRole("button", { name: "Check now" }).click();
    await expect(dialog.getByRole("alert")).toBeVisible();
    await expect(dialog.getByText("Verified", { exact: true })).toHaveCount(0);
    await dialog.getByRole("button", { name: "Close", exact: true }).last().click();

    await verifyOwnership(page);
  });

  await test.step("the assessment runs in the worker and stores findings", async () => {
    await runAssessment(page, WEAK_HOST);
    await expect(page.getByRole("link", { name: HEADER_FINDING }).first()).toBeVisible();
  });
  const scanId = idFrom(page);

  await test.step("a finding is triaged, and the change stays in its history", async () => {
    await page.getByRole("link", { name: HEADER_FINDING }).first().click();
    await expect(page).toHaveURL(/\/vulnerabilities\/[0-9a-f-]{36}$/);
    await expect(page.getByRole("list", { name: "Stored evidence" })).toBeVisible();
    await page.getByLabel("Triage status").selectOption("accepted");
    await page.getByLabel("Note").fill("Accepted for the test");
    await page.getByRole("button", { name: "Save triage" }).click();
    await expect(page.getByRole("list", { name: "History of the finding" })).toContainText("Accepted for the test");
    await page.reload();
    await expect(page.getByLabel("Triage status")).toHaveValue("accepted");
  });

  let reportId = "";
  await test.step("a report is generated and downloaded", async () => {
    await page.goto("/reports");
    await page.getByRole("button", { name: "Request report" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Request a report" });
    await dialog.getByLabel("Assessment").selectOption(scanId);
    await dialog.getByRole("button", { name: "Request report" }).click();
    await expect(dialog).toBeHidden();

    // The list polls until the worker has stored the file.
    const button = page.getByRole("button", { name: /^Download report / });
    await expect(button).toBeVisible({ timeout: 30_000 });
    const [download] = await Promise.all([page.waitForEvent("download"), button.click()]);
    const content = await readFile(await download.path());
    expect(content.subarray(0, 5).toString()).toBe("%PDF-");

    const { items } = await (await api(page, "GET", "/api/v1/reports")).json();
    reportId = items[0].id;
    expect(content.length).toBe(items[0].size_bytes);
  });

  await test.step("the bell lists what happened and is cleared", async () => {
    await page.reload();
    await page.getByRole("button", { name: /^Notifications, \d+ unread$/ }).click();
    const panel = page.getByRole("dialog", { name: "Notifications" });
    await expect(panel.getByRole("link", { name: /Assessment completed/ })).toBeVisible();
    await panel.getByRole("button", { name: "Mark all as read" }).click();
    await expect(page.getByRole("button", { name: "Notifications", exact: true })).toBeVisible();
    await panel.getByRole("link", { name: /Assessment completed/ }).click();
    await expect(page).toHaveURL(new RegExp(`/website-scans/${scanId}$`));
    await page.reload();
    await expect(page.getByRole("button", { name: "Notifications", exact: true })).toBeVisible();
  });

  await test.step("the audit log names the actions and can be filtered", async () => {
    await page.goto("/settings");
    await page.getByRole("button", { name: "Audit log" }).click();
    const table = page.getByRole("table");
    await expect(table).toContainText(account.name);
    const all = await table.getByRole("row").count();
    await page.getByLabel("Action").selectOption("scan.created");
    await expect(table.getByRole("row")).toHaveCount(2); // the header and one entry
    expect(all).toBeGreaterThan(4);
  });

  await test.step("deleting the asset takes its report with it", async () => {
    await page.goto(`/assets/${assetId}`);
    await page.getByRole("button", { name: "Delete asset" }).first().click();
    await page.getByRole("dialog", { name: "Delete this asset?" }).getByRole("button", { name: /^Delete/ }).click();
    await expect(page).toHaveURL(/\/assets$/);
    expect((await api(page, "GET", `/api/v1/reports/${reportId}/download`)).status()).toBe(404);
  });
});

test("ownership can be proven with a file, and a hardened site has no findings", async ({ page }) => {
  const account = newAccount("file");
  await register(page, account);
  await verifyEmail(page, account);
  await addAsset(page, HARDENED_HOST, "Hardened site");
  await verifyOwnership(page, "files");
  await runAssessment(page, HARDENED_HOST);
  await expect(page.getByText("0 recorded · 0 new · 0 updated · 0 reopened")).toBeVisible();
  await expect(page.getByText("This assessment recorded no finding that is still current for its assets.")).toBeVisible();
});

test("an account with an unverified address cannot start an assessment", async ({ page }) => {
  await register(page, newAccount("unverified"));
  await addAsset(page, WEAK_HOST, "Unverified owner");
  await verifyOwnership(page);
  const response = await api(page, "POST", "/api/v1/scans", { data: { asset_id: idFrom(page) } });
  expect(response.status()).toBe(403);
});
