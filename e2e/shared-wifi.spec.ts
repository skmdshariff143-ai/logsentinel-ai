import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

const compareButton = (page: Page) => page.getByRole("button", { name: "Compare shared Wi-Fi logins" }).first();
const dialogOf = (page: Page) => page.getByRole("dialog");
const sampleButton = (page: Page) => page.getByRole("main").getByRole("button", { name: "Load sample investigation" }).first();
const side = (page: Page, id: string) => page.getByTestId(`wifi-side-${id}`);
const cite = (page: Page, id: string, eventId: string) =>
  side(page, id).locator(`button[data-event-id="${eventId}"]`).first();
const activeCitation = (page: Page) =>
  page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    return el ? `${el.dataset.side ?? ""}/${el.dataset.eventId ?? ""}` : "";
  });

// Server-rendered buttons are visible before React attaches handlers; wait for the network to settle.
async function gotoHydrated(page: Page) {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
}

async function openComparison(page: Page) {
  await gotoHydrated(page);
  await compareButton(page).click();
  await expect(side(page, "same-account")).toBeVisible();
  await expect(side(page, "shared-ip")).toBeVisible();
}

async function expectNoPageScroll(page: Page) {
  const widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBeLessThanOrEqual(widths.client);
}

test("compares the two shared Wi-Fi logins with scoped citations", async ({ page }) => {
  await openComparison(page);
  const left = side(page, "same-account");
  const right = side(page, "shared-ip");

  await expect(left).toContainText("203.0.113.10");
  await expect(left).toContainText("Linked");
  await expect(left).toContainText("alice failed 5 times from 203.0.113.10");
  await expect(left.getByTestId("wifi-timing-same-account")).toHaveText("Login came 30s after the first failureLogin came 22s after the last failure");
  await expect(left).toContainText("30 seconds after the first failure and 22 seconds after the last failure");
  await expect(right).toContainText("198.51.100.20");
  await expect(right).toContainText("Not linked");
  await expect(right).toContainText("The failures were for alice but the successful login was for bob");
  await expect(right.getByTestId("wifi-timing-shared-ip")).toHaveText(
    "Login came 5m after the first failureLogin came 4m 52s after the last failure for alice",
  );
  await expect(right).toContainText("The last failure, for alice, came 4 minutes 52 seconds before the login");
  await expect(right).toContainText("SSH-001");
  for (const eventId of ["EVT-0001", "EVT-0006"]) {
    await expect(cite(page, "same-account", eventId)).toBeVisible();
    await expect(cite(page, "shared-ip", eventId)).toBeVisible();
  }

  const dialog = dialogOf(page);
  await cite(page, "same-account", "EVT-0006").click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("203.0.113.10");
  await expect(dialog).not.toContainText("198.51.100.20");
  const loginRow = dialog.locator("#evt-row-EVT-0006");
  await expect(loginRow).toBeVisible();
  await expect(loginRow).toBeFocused();
  await expect(loginRow).toContainText("accepted");
  await expect(loginRow).toContainText("alice");

  await page.getByRole("button", { name: "Close investigation details" }).click();
  await expect(dialog).toHaveCount(0);

  await cite(page, "shared-ip", "EVT-0001").click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("198.51.100.20");
  await expect(dialog).not.toContainText("203.0.113.10");
  const failureRow = dialog.locator("#evt-row-EVT-0001");
  await expect(failureRow).toBeVisible();
  await expect(failureRow).toBeFocused();
});

test("the same event ID resolves to each side's own log and focus returns to its button", async ({ page }) => {
  await openComparison(page);
  const dialog = dialogOf(page);
  await cite(page, "same-account", "EVT-0001").click();
  await expect(dialog).toContainText("203.0.113.10");
  await expect(dialog).not.toContainText("198.51.100.20");
  const leftRow = dialog.locator("#evt-row-EVT-0001");
  await expect(leftRow).toContainText("alice");
  await expect(leftRow).toContainText("failed_password");
  await page.getByRole("button", { name: "Close investigation details" }).click();
  await expect(dialog).toHaveCount(0);
  expect(await activeCitation(page)).toBe("same-account/EVT-0001");

  await cite(page, "shared-ip", "EVT-0001").click();
  await expect(dialog).toContainText("198.51.100.20");
  await expect(dialog).not.toContainText("203.0.113.10");
  const rightRow = dialog.locator("#evt-row-EVT-0001");
  await expect(rightRow).toContainText("alice");
  await expect(rightRow).toContainText("failed_password");
});

test("the comparison is operable by keyboard alone and announces itself", async ({ page }) => {
  await gotoHydrated(page);
  const tabUntil = async (reached: () => Promise<boolean>) => {
    for (let i = 0; i < 80; i++) {
      await page.keyboard.press("Tab");
      if (await reached()) return;
    }
    throw new Error("Tab never reached the target");
  };
  await tabUntil(() => page.evaluate(() => document.activeElement?.textContent?.includes("Compare shared Wi-Fi logins") ?? false));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Shared Wi-Fi comparison" })).toBeFocused();
  await expect(page.getByRole("status").filter({ hasText: "Shared Wi-Fi comparison loaded" })).toHaveText(
    "Shared Wi-Fi comparison loaded: same account linked, shared IP not linked",
  );

  await tabUntil(async () => (await activeCitation(page)) === "same-account/EVT-0006");
  await page.keyboard.press("Enter");
  const dialog = dialogOf(page);
  await expect(dialog.locator("#evt-row-EVT-0006")).toBeFocused();
  await expect(page.getByRole("status").filter({ hasText: "Showing EVT-0006" })).toHaveText(
    "Showing EVT-0006 in Shared Wi-Fi demo: same account, case 203.0.113.10",
  );
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(await activeCitation(page)).toBe("same-account/EVT-0006");
});

test("a note on a demo case persists in its own browser context and not in another", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL;
  const note = `QA note ${Date.now()}`;
  const openCase = async (page: Page) => {
    await openComparison(page);
    await cite(page, "shared-ip", "EVT-0006").click();
    await expect(dialogOf(page)).toBeVisible();
  };

  const contextA = await browser.newContext({ baseURL });
  const a = await contextA.newPage();
  await openCase(a);
  await dialogOf(a).getByLabel("Analyst note").fill(note);
  await dialogOf(a).getByRole("button", { name: "Save analyst record" }).click();
  const status = dialogOf(a).getByRole("status");
  await expect(status).toContainText(/Saved|Not saved|No save confirmed/);
  const storageMode = (await status.innerText()).trim();
  testInfo.annotations.push({ type: "storage-mode", description: storageMode });
  console.log(`Observed storage mode: ${storageMode}`);
  expect(storageMode).not.toMatch(/Not saved|No save confirmed/);
  await a.getByRole("button", { name: "Close investigation details" }).click();
  await expect(side(a, "shared-ip").getByTestId("wifi-storage-shared-ip")).toHaveText(`Record for this case: ${storageMode}`);

  await a.reload();
  await openCase(a);
  await expect(dialogOf(a).getByLabel("Analyst note")).toHaveValue(note);
  await contextA.close();

  const contextB = await browser.newContext({ baseURL });
  const b = await contextB.newPage();
  await openCase(b);
  await expect(dialogOf(b).getByLabel("Analyst note")).toHaveValue("");
  await contextB.close();
});

test("the comparison does not scroll horizontally at 375px", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openComparison(page);
  await expectNoPageScroll(page);
});

test("a citation at 375px focuses its row inside the viewport without page scroll", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await openComparison(page);
  const button = cite(page, "shared-ip", "EVT-0001");
  const box = await button.boundingBox();
  expect(box!.width).toBeGreaterThanOrEqual(44);
  expect(box!.height).toBeGreaterThanOrEqual(44);
  await button.click();
  const row = dialogOf(page).locator("#evt-row-EVT-0001");
  await expect(row).toBeFocused();
  await expect(row).toBeInViewport();
  await expectNoPageScroll(page);
});

test("the original sample keeps its headline numbers", async ({ page }) => {
  await gotoHydrated(page);
  await sampleButton(page).click();
  const value = (label: string) => page.locator(`[data-kpi="${label}"] [data-kpi-value]`);
  await expect(value("Parsed events")).toHaveText("55");
  await expect(value("Flagged events")).toHaveText("35");
  await expect(value("Ranked investigations")).toHaveText("3");
});

test("a local brief without an API key cites only verified events", async ({ page }) => {
  await gotoHydrated(page);
  await sampleButton(page).click();
  await page.getByRole("button", { name: /Open investigation/ }).first().click();
  const dialog = dialogOf(page);
  await dialog.getByRole("button", { name: "Generate Investigation Brief" }).click();
  await expect(dialog).toContainText("Local evidence summary");
  await expect(dialog).toContainText("0 rejected");
});

test("the exported Markdown carries the same linked sentence as the detail screen", async ({ page }) => {
  await gotoHydrated(page);
  await sampleButton(page).click();
  await page.getByRole("button", { name: /Open investigation/ }).first().click();
  const dialog = dialogOf(page);
  const sentence = (await dialog.locator("#login-links-heading").locator("..").locator("li p").first().innerText()).trim();
  expect(sentence).toContain("EVT-0022");
  expect(sentence).toContain("44s after the first failure and 5s after the last failure");

  const download = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export Markdown (.md)" }).click();
  const markdown = readFileSync((await (await download).path())!, "utf8");
  expect(markdown).toContain(sentence);
});
