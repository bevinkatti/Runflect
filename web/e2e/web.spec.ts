import { expect, test } from "@playwright/test";

const API = "http://127.0.0.1:18765";
const PRIVATE_MARKERS = [
  "E2E_PRIVATE_INPUT_SENTINEL",
  "E2E_PRIVATE_OUTPUT_SENTINEL",
  "E2E_PRIVATE_ERROR_SENTINEL",
  "E2E_PRIVATE_BENCH_SENTINEL",
];

test("landing navigation enters the live workspace", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Turn agent execution into/ })).toBeVisible();
  await page.getByRole("link", { name: "Open local app" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole("heading", { name: "Execution overview" })).toBeVisible();
  await expect(page.locator(".metric-card").filter({ hasText: "Total runs" }).locator(".metric-value")).toHaveText("3");
});

test("dashboard failure action opens the corresponding recorded run", async ({ page }) => {
  await page.goto("/dashboard");
  await expect(page.locator(".metric-card").filter({ hasText: "Failed runs" }).locator(".metric-value")).toHaveText("1");
  await page.getByRole("link", { name: "Investigate failed run E2E failed run" }).click();
  await expect(page).toHaveURL(/\/runs\/[0-9a-f-]+$/i);
  await expect(page.getByRole("heading", { name: "E2E failed run" })).toBeVisible();
});

test("runs view opens a nested trace and selecting a span shows safe details", async ({ page }) => {
  await page.goto("/runs");
  await expect(page.getByRole("heading", { name: "Execution runs" })).toBeVisible();
  await page.getByRole("link", { name: "E2E failed run" }).click();
  await expect(page.getByRole("heading", { name: "Span hierarchy" })).toBeVisible();
  await expect(page.locator(".trace-header .status-pill")).toHaveText("error");

  const root = page.getByRole("button", { name: "Select span: agent.failure" });
  const child = page.getByRole("button", { name: "Select span: tool.failure" });
  await expect(root).toBeVisible();
  await expect(child).toBeVisible();
  await expect(child.locator("xpath=ancestor::ul[1]").locator("xpath=ancestor::li[1]")).toContainText("agent.failure");
  await expect(root.locator("xpath=ancestor::div[contains(@class,'span-row')][1]").locator(".status-pill")).toHaveText("error");
  await expect(child.locator("xpath=ancestor::div[contains(@class,'span-row')][1]").locator(".status-pill")).toHaveText("error");

  await child.focus();
  await page.keyboard.press("Enter");
  await expect(child).toHaveAttribute("aria-pressed", "true");
  const detail = page.getByRole("region", { name: "Selected span details" });
  await expect(detail.getByRole("heading", { name: "tool.failure" })).toBeVisible();
  await expect(detail).toContainText("LookupError");
  await expect(detail).toContainText("tool.name=lookup");
  await expect(detail).toContainText("Parent span");
  await expect(detail).toContainText("Duration");
  await expect(detail).toContainText("Inputs, outputs, error messages, credentials, and approval data are not exposed");
  for (const marker of PRIVATE_MARKERS) await expect(page.getByText(marker, { exact: false })).toHaveCount(0);
});

test("cancelled run has a clear cancelled status", async ({ page }) => {
  await page.goto("/runs");
  await page.getByRole("link", { name: "E2E cancelled run" }).click();
  await expect(page.locator(".trace-header .status-pill")).toHaveText("cancelled");
  await expect(page.getByRole("button", { name: "Select span: agent.cancelled" }).locator("xpath=ancestor::div[contains(@class,'span-row')][1]").locator(".status-pill")).toHaveText("cancelled");
});

test("successful run and spans display success status", async ({ page }) => {
  await page.goto("/runs");
  await page.getByRole("link", { name: "E2E successful run" }).click();
  await expect(page.locator(".trace-header .status-pill")).toHaveText("ok");
  await expect(page.getByRole("button", { name: "Select span: agent.root" }).locator("xpath=ancestor::div[contains(@class,'span-row')][1]").locator(".status-pill")).toHaveText("ok");
  await expect(page.getByRole("button", { name: "Select span: tool.lookup" }).locator("xpath=ancestor::div[contains(@class,'span-row')][1]").locator(".status-pill")).toHaveText("ok");
});

test("Policies shows persisted policy decisions from the isolated database", async ({ page }) => {
  await page.goto("/policies");
  await expect(page.getByRole("heading", { name: "Policy evidence" })).toBeVisible();
  await expect(page.locator(".policy-number").filter({ hasText: "Allow decisions" })).toContainText("1");
  await expect(page.getByRole("heading", { name: "Recent tool decisions" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "e2e-policy" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "1.2" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "lookup" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "allow", exact: true })).toBeVisible();
  await expect(page.getByText("approval_supplied", { exact: false })).toHaveCount(0);
});

test("Bench and Supply Chain show the supplied versioned reports and coverage", async ({ page }) => {
  await page.goto("/bench");
  await expect(page.getByRole("heading", { name: "Runflect Bench" })).toBeVisible();
  await expect(page.getByText("e2e-local-fixture · v0.1")).toBeVisible();
  await expect(page.getByText("e2e-allow-case")).toBeVisible();
  await expect(page.getByRole("row", { name: /e2e-allow-case/ })).toContainText("passed");

  await page.goto("/supply-chain");
  await expect(page.getByRole("heading", { name: "Repository evidence" })).toBeVisible();
  await expect(page.getByText("Dependency declaration is not an exact version")).toBeVisible();
  await expect(page.getByText("declared_specifier: >=2.0", { exact: false })).toBeVisible();
  await page.getByText("Coverage details and limitations").click();
  await expect(page.getByText("invalid_python_syntax", { exact: false })).toBeVisible();
  await expect(page.getByText("Runtime connection: unknown")).toBeVisible();
});

test("empty database and missing reports give useful empty states", async ({ page, request }) => {
  await page.route("**/api/**", (route) => route.continue({ url: route.request().url().replace(":18765", ":18766") }));
  await page.goto("/dashboard");
  await expect(page.getByText("Your local workspace is ready for its first trace.")).toBeVisible();
  await expect(page.getByText("Nothing is simulated")).toBeVisible();

  await page.goto("/bench");
  await expect(page.getByText("No Bench report is connected.")).toBeVisible();
  await page.goto("/policies");
  await expect(page.getByText("Policy data appears after your first recorded tool call.")).toBeVisible();
  await page.goto("/supply-chain");
  await expect(page.getByText("No repository scan report is connected.")).toBeVisible();
  const missingScan = await request.get("http://127.0.0.1:18766/api/supply-chain");
  expect(missingScan.ok()).toBeTruthy();
  expect((await missingScan.json()).report_state).toBe("missing");
});

test("API unavailability shows an alert and retry recovers", async ({ page }) => {
  let unavailable = true;
  await page.route("**/api/overview**", (route) => unavailable ? route.abort() : route.continue());
  await page.goto("/dashboard");
  await expect(page.locator(".state-error")).toContainText("Couldn’t reach local data");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  unavailable = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "Execution overview" })).toBeVisible();
  await expect(page.locator(".metric-card").filter({ hasText: "Total runs" }).locator(".metric-value")).toHaveText("3");

  let scanUnavailable = true;
  await page.route("**/api/supply-chain**", (route) => scanUnavailable ? route.abort() : route.continue());
  await page.goto("/supply-chain");
  await expect(page.locator(".state-error")).toContainText("Couldn’t reach local data");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  scanUnavailable = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("Dependency declaration is not an exact version")).toBeVisible();
});

test("invalid run identifiers show a useful not-found state", async ({ page }) => {
  await page.goto("/runs/not-a-uuid");
  await expect(page.getByRole("heading", { name: "Run not found." })).toBeVisible();
  await expect(page.getByText("invalid or no longer exists")).toBeVisible();
  await expect(page.getByRole("link", { name: "All runs" })).toBeVisible();
});

test("API responses and rendered pages exclude sensitive fixture markers", async ({ page, request }) => {
  const runs = await request.get(`${API}/api/runs?limit=100`);
  expect(runs.ok()).toBeTruthy();
  const rows = await runs.json() as Array<{ run_id: string; name: string }>;
  const failed = rows.find((run) => run.name === "E2E failed run");
  expect(failed).toBeTruthy();
  const trace = await request.get(`${API}/api/runs/${failed!.run_id}`);
  const traceBody = await trace.text();
  expect(trace.ok()).toBeTruthy();
  for (const marker of PRIVATE_MARKERS) expect(traceBody).not.toContain(marker);

  const bench = await request.get(`${API}/api/bench`);
  expect(bench.ok()).toBeTruthy();
  for (const marker of PRIVATE_MARKERS) expect(await bench.text()).not.toContain(marker);

  const scan = await request.get(`${API}/api/supply-chain`);
  expect(scan.ok()).toBeTruthy();
  const scanBody = await scan.json();
  expect(scanBody.report_state).toBe("ready");
  expect(scanBody.findings[0].title).toBe("Dependency declaration is not an exact version");
  expect(scanBody.parse_errors[0].reason).toBe("invalid_python_syntax");
  expect(scanBody.runtime_relationship_status).toBe("unknown");
  for (const marker of PRIVATE_MARKERS) expect(JSON.stringify(scanBody)).not.toContain(marker);

  await page.goto(`/runs/${failed!.run_id}`);
  for (const marker of PRIVATE_MARKERS) await expect(page.getByText(marker, { exact: false })).toHaveCount(0);
});

test("desktop and mobile navigation remain usable without horizontal overflow", async ({ page }) => {
  await page.goto("/dashboard");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
  await expect(page.getByRole("navigation", { name: "Application navigation" })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("button", { name: "Open navigation" })).toBeVisible();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(page.getByRole("button", { name: "Close navigation", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Supply Chain" }).click();
  await expect(page).toHaveURL(/\/supply-chain$/);
  await expect(page.getByRole("heading", { name: "Repository evidence" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Close navigation", exact: true })).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
});
