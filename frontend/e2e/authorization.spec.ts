import { expect, test } from "@playwright/test";
import {
  WEAK_HOST,
  addAsset,
  api,
  idFrom,
  mailedLink,
  newAccount,
  operator,
  register,
  runAssessment,
  signIn,
  verifyEmail,
  verifyOwnership,
} from "./support";

test("another organization's records do not exist for a tenant", async ({ page, browser }) => {
  const owner = newAccount("tenant-a");
  await register(page, owner);
  await verifyEmail(page, owner);
  await addAsset(page, WEAK_HOST, "Private asset");
  const assetId = idFrom(page);
  await verifyOwnership(page);
  await runAssessment(page, WEAK_HOST);
  const scanId = idFrom(page);
  const findings = await (await api(page, "GET", `/api/v1/findings?asset_id=${assetId}`)).json();
  const findingId = findings.items[0].id;
  const report = await api(page, "POST", "/api/v1/reports", { data: { scan_id: scanId } });
  const reportId = (await report.json()).id;
  const bell = await (await api(page, "GET", "/api/v1/notifications")).json();

  const context = await browser.newContext();
  const stranger = await context.newPage();
  await register(stranger, newAccount("tenant-b"));

  for (const [path, message] of [
    [`/assets/${assetId}`, "Asset not found"],
    [`/website-scans/${scanId}`, "Assessment not found"],
    [`/vulnerabilities/${findingId}`, "Finding not found"],
    [`/reports/${reportId}`, "Report not found"],
  ]) {
    await stranger.goto(path);
    await expect(stranger.getByText(message)).toBeVisible();
    await expect(stranger.getByText(WEAK_HOST)).toHaveCount(0);
  }

  const requests = [
    ["GET", `/api/v1/assets/${assetId}`],
    ["DELETE", `/api/v1/assets/${assetId}`],
    ["GET", `/api/v1/scans/${scanId}`],
    ["POST", `/api/v1/scans/${scanId}/cancel`],
    ["GET", `/api/v1/findings/${findingId}`],
    ["GET", `/api/v1/reports/${reportId}/download`],
    ["POST", `/api/v1/notifications/${bell.items[0].id}/read`],
  ] as const;
  for (const [method, url] of requests) {
    expect((await api(stranger, method, url)).status(), `${method} ${url}`).toBe(404);
  }
  for (const url of ["/api/v1/assets", "/api/v1/scans", "/api/v1/findings", "/api/v1/reports", "/api/v1/notifications"]) {
    expect((await (await api(stranger, "GET", url)).json()).total, url).toBe(0);
  }
  // The audit log of the second organization holds only its own actions.
  const log = await (await api(stranger, "GET", "/api/v1/audit-logs")).text();
  expect(log).not.toContain(assetId);

  expect((await api(page, "GET", `/api/v1/assets/${assetId}`)).status()).toBe(200);
  await context.close();
});

test("a viewer reads, and is refused every change by the console and the API", async ({ page, browser }) => {
  const owner = newAccount("owner");
  await register(page, owner);
  await verifyEmail(page, owner);
  await addAsset(page, WEAK_HOST, "Shared asset");
  const assetId = idFrom(page);
  const { slug } = await (await api(page, "GET", "/api/v1/organizations/current")).json();

  // Members are managed on the operator command line; the owner signs in there.
  const viewer = newAccount("viewer");
  const answers = [owner.email, owner.password, "yes"];
  await operator(["users", "create", viewer.email], answers);
  await operator(["members", "add", viewer.email, "--org", slug, "--role", "viewer"], answers);

  const context = await browser.newContext();
  const member = await context.newPage();
  await member.goto("/forgot-password");
  await member.getByLabel("Email").fill(viewer.email);
  await member.getByRole("button", { name: "Send reset link" }).click();
  await member.goto(await mailedLink(viewer.email, "/reset-password"));
  await member.getByLabel("New password", { exact: true }).fill(viewer.password);
  await member.getByLabel("Confirm new password").fill(viewer.password);
  await member.getByRole("button", { name: "Reset password" }).click();
  await expect(member.getByRole("button", { name: "Reset password" })).toBeHidden();
  await signIn(member, viewer.email, viewer.password);
  await expect(member.getByRole("button", { name: viewer.email })).toBeVisible();

  await member.goto("/assets");
  await expect(member.getByRole("link", { name: "Shared asset" })).toBeVisible();
  await expect(member.getByTitle("Your role cannot add assets")).toBeDisabled();
  await expect(member.getByRole("button", { name: "Delete Shared asset" })).toHaveCount(0);

  await member.goto("/settings");
  await expect(member.getByRole("button", { name: "Organization" })).toBeVisible();
  await expect(member.getByRole("button", { name: "Audit log" })).toHaveCount(0);
  await member.getByRole("button", { name: "Organization" }).click();
  await expect(member.getByText(owner.email)).toBeVisible();
  await expect(member.getByRole("button", { name: "Delete organization" })).toHaveCount(0);

  const asset = { type: "website", hostname: "new.example.com", scheme: "https", authorization_attestation: true };
  const refused = [
    ["POST", "/api/v1/assets", asset],
    ["DELETE", `/api/v1/assets/${assetId}`, undefined],
    ["POST", "/api/v1/scans", { asset_id: assetId }],
    ["GET", "/api/v1/audit-logs", undefined],
    ["DELETE", "/api/v1/organizations/current", { password: viewer.password, slug }],
  ] as const;
  for (const [method, url, data] of refused) {
    expect((await api(member, method, url, { data })).status(), `${method} ${url}`).toBe(403);
  }
  await context.close();

  // The owner's own change is refused too when the CSRF token is missing.
  expect((await api(page, "DELETE", `/api/v1/assets/${assetId}`, { csrf: false })).status()).toBe(403);
  expect((await api(page, "GET", `/api/v1/assets/${assetId}`)).status()).toBe(200);
});
