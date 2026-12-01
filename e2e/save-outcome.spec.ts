import { expect, test, type Page, type Route } from "@playwright/test";

// Synthetic data only: the committed mixed-upload fixture and a made-up note.
const NOTE = "synthetic e2e note";
const UNCONFIRMED = "Saved in this browser; server save unconfirmed.";
const dialogOf = (page: Page) => page.getByRole("dialog");
const saveStatus = (page: Page) => dialogOf(page).getByRole("status").filter({ hasText: /Saved|Not saved|No save confirmed|Saving|Loaded from the server/ });
const openTopCase = (page: Page) => page.getByRole("button", { name: "Open investigation" }).first().click();

async function openUploadedCase(page: Page) {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.getByLabel("Upload log file").setInputFiles("public/samples/mixed-upload.log");
  await expect(page.getByTestId("import-summary-source")).toHaveText("mixed-upload.log");
  await openTopCase(page);
}

async function onPut(page: Page, handle: (route: Route) => Promise<void>) {
  await page.route("**/api/investigations", (route) => (route.request().method() === "PUT" ? handle(route) : route.fallback()));
}

async function save(page: Page) {
  await dialogOf(page).getByLabel("Analyst note").fill(NOTE);
  await dialogOf(page).getByRole("button", { name: "Save analyst record" }).click();
}

async function expectOutcomeAfterReload(page: Page, text: string, where: string, retry: boolean) {
  await page.reload();
  await page.waitForLoadState("networkidle");
  await openTopCase(page);
  await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(NOTE);
  await expect(saveStatus(page)).toHaveText(retry ? `${text}Retry save` : text);
  await expect(dialogOf(page)).toContainText(new RegExp(`Last saved: .*\\(${where}\\)`));
  await expect(dialogOf(page)).toContainText("All analyst changes saved in this browser");
}

test("a response lost after the server received the save stays unconfirmed across reload", async ({ page }) => {
  await openUploadedCase(page);
  let serverReply: { persistedToDisk?: boolean } = {};
  await onPut(page, async (route) => {
    serverReply = await (await route.fetch()).json();
    await route.abort();
  });
  await save(page);
  await expect(saveStatus(page)).toHaveText(`${UNCONFIRMED}Retry save`);
  expect(serverReply.persistedToDisk).toBe(true);
  // The GET after reload returns the server's copy; that must not upgrade the outcome
  await expectOutcomeAfterReload(page, UNCONFIRMED, "in this browser; server save unconfirmed", true);

  await page.unroute("**/api/investigations");
  await saveStatus(page).getByRole("button", { name: "Retry save" }).click();
  await expect(saveStatus(page)).toHaveText("Saved on server");
});

test("reloading in the middle of a save shows it as unconfirmed", async ({ page }) => {
  await openUploadedCase(page);
  await onPut(page, () => new Promise<void>(() => {}));
  await save(page);
  await expect(saveStatus(page)).toHaveText("Saving...");
  await expectOutcomeAfterReload(page, UNCONFIRMED, "in this browser; server save unconfirmed", true);
});

for (const [status, reason] of [
  [503, "workspace limit reached or server unavailable"],
  [500, "server error"],
] as const) {
  test(`a ${status} reply says the server did not save, also after reload`, async ({ page }) => {
    await openUploadedCase(page);
    await onPut(page, (route) => route.fulfill({ status, json: { error: "mocked" } }));
    await save(page);
    const text = `Saved in this browser. The server did not save it: ${reason}.`;
    await expect(saveStatus(page)).toHaveText(`${text}Retry save`);
    await expectOutcomeAfterReload(page, text, "in this browser; server did not save it", true);
  });
}

test("a memory-only server reply says a temporary copy may be kept, also after reload", async ({ page }) => {
  await openUploadedCase(page);
  await onPut(page, (route) => route.fulfill({ json: { record: route.request().postDataJSON().record, persistedToDisk: false } }));
  await save(page);
  const text = "Saved in this browser. The server could not save it to disk; it received the note and may keep a temporary copy.";
  await expect(saveStatus(page)).toHaveText(text);
  await expectOutcomeAfterReload(page, text, "in this browser; server could not save to disk", false);
});

test("Retry in a stale tab sends the newer note another tab saved, not its own older one", async ({ page, context }) => {
  const other = await context.newPage();
  await openUploadedCase(page);
  await openUploadedCase(other);
  await context.route("**/api/investigations", (route) => (route.request().method() === "PUT" ? route.abort() : route.fallback()));
  for (const [tab, note] of [[page, "A-old"], [other, "B-new"]] as const) {
    await dialogOf(tab).getByLabel("Analyst note").fill(note);
    await dialogOf(tab).getByRole("button", { name: "Save analyst record" }).click();
    await expect(saveStatus(tab)).toHaveText(`${UNCONFIRMED}Retry save`);
  }
  await context.unroute("**/api/investigations");

  const sent = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/api/investigations"));
  await saveStatus(page).getByRole("button", { name: "Retry save" }).click();
  expect((await sent).postDataJSON().record.note).toBe("B-new");
  await expect(saveStatus(page)).toHaveText("Saved on server");
  expect(await page.evaluate(() => localStorage.getItem("logsentinel.investigations.v1"))).toContain("B-new");
});

test("a note only the server kept is not described as saved in this browser after reload", async ({ page }) => {
  await page.addInitScript(() => {
    const setItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key: string, value: string) {
      if (key === "logsentinel.investigations.v1") throw new DOMException("synthetic", "QuotaExceededError");
      setItem.call(this, key, value);
    };
  });
  await openUploadedCase(page);
  await save(page);
  await expect(saveStatus(page)).toHaveText("Saved on server. This browser could not keep a copy.");

  const loaded = page.waitForResponse((r) => r.request().method() === "GET" && r.url().endsWith("/api/investigations"));
  await page.reload();
  await loaded;
  await openTopCase(page);
  await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(NOTE);
  await expect(saveStatus(page)).toHaveText("Loaded from the server; this browser has no copy of this version.");
  await expect(dialogOf(page)).toContainText(/Record time: .*\(loaded from the server; no browser copy of this version\)/);
  await expect(dialogOf(page)).toContainText("No unsaved changes");
  await expect(dialogOf(page)).not.toContainText("saved in this browser", { ignoreCase: true });
});

test.describe("an edit only this tab holds, while another tab writes", () => {
  const RECORDS = "logsentinel.investigations.v1";
  const NOT_SAVED = "No save confirmed. Your text is kept on this page until you reload or close it.";
  const NEWER = "Not saved: a newer version of this note exists";
  const OTHER_NOTE = "synthetic note from the second tab";

  /** Only this tab's record writes hit the quota. */
  const failBrowserWrites = (page: Page) =>
    page.addInitScript((records) => {
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key: string, value: string) {
        if (key === records) throw new DOMException("synthetic", "QuotaExceededError");
        setItem.call(this, key, value);
      };
    }, RECORDS);

  /** Saves in the other tab and returns once this tab has handled the storage event. */
  async function saveInOtherTab(page: Page, other: Page) {
    await page.evaluate((records) => {
      window.addEventListener("storage", (e) => {
        if (e.key === records) document.body.dataset.otherTabWrote = "yes";
      });
    }, RECORDS);
    await dialogOf(other).getByLabel("Analyst note").fill(OTHER_NOTE);
    await dialogOf(other).getByRole("button", { name: "Save analyst record" }).click();
    await expect(saveStatus(other)).toHaveText("Saved on server");
    await expect(page.locator("body")).toHaveAttribute("data-other-tab-wrote", "yes");
  }

  /** A case from the built-in synthetic sample, which the uploaded file does not contain. */
  async function openOtherCase(page: Page) {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.getByRole("button", { name: "Load sample investigation" }).first().click();
    await openTopCase(page);
  }

  async function expectHeld(page: Page, text: string) {
    await expect(saveStatus(page)).toContainText(text);
    await expect(saveStatus(page).getByRole("button", { name: "Retry save" })).toBeVisible();
    await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(NOTE);
  }

  test("a different case saved there leaves the failed note, warning and Retry", async ({ page, context }) => {
    const other = await context.newPage();
    await failBrowserWrites(page);
    await onPut(page, (route) => route.abort());
    await openUploadedCase(page);
    await save(page);
    await expectHeld(page, NOT_SAVED);
    await openOtherCase(other);
    await saveInOtherTab(page, other);
    await expectHeld(page, NOT_SAVED);
  });

  test("the same case saved there is a visible conflict and is replaced only by Retry", async ({ page, context }) => {
    const other = await context.newPage();
    await failBrowserWrites(page);
    await onPut(page, (route) => route.abort());
    await openUploadedCase(page);
    await save(page);
    await expectHeld(page, NOT_SAVED);
    await openUploadedCase(other);
    const puts: string[] = [];
    page.on("request", (r) => {
      if (r.method() === "PUT") puts.push(r.url());
    });
    await saveInOtherTab(page, other);
    await expectHeld(page, NEWER);
    const kept = () => other.evaluate(async (key) => {
      const server = await (await fetch("/api/investigations", { cache: "no-store" })).json();
      return JSON.stringify(server.records) + localStorage.getItem(key);
    }, RECORDS);
    expect(await kept()).toContain(OTHER_NOTE);
    expect(await kept()).not.toContain(NOTE);
    expect(puts).toEqual([]);

    await page.unroute("**/api/investigations");
    const sent = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/api/investigations"));
    await saveStatus(page).getByRole("button", { name: "Retry save" }).click();
    expect((await sent).postDataJSON().record.note).toBe(NOTE);
    await expect(saveStatus(page)).toHaveText("Saved on server. This browser could not keep a copy.");
  });

  test("an unedited form shows the note another tab saved", async ({ page, context }) => {
    const other = await context.newPage();
    await openUploadedCase(page);
    await openUploadedCase(other);
    await saveInOtherTab(page, other);
    await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(OTHER_NOTE);
    await expect(dialogOf(page)).not.toContainText("Unsaved changes");
  });

  for (const retry of [false, true]) {
    test(`an edited form is a conflict, not an overwrite, when another tab saves the same case${retry ? " (Retry overwrites)" : ""}`, async ({ page, context }) => {
      const other = await context.newPage();
      await openUploadedCase(page);
      await openUploadedCase(other);
      await dialogOf(page).getByLabel("Analyst note").fill(NOTE);
      const puts: string[] = [];
      page.on("request", (r) => {
        if (r.method() === "PUT") puts.push(r.url());
      });
      await saveInOtherTab(page, other);
      await expect(saveStatus(page)).toContainText(NEWER);
      await expect(saveStatus(page).getByRole("button", { name: "Retry save" })).toBeVisible();
      await expect(saveStatus(page).getByRole("button", { name: "Use newer version" })).toBeVisible();
      await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(NOTE);
      await expect(dialogOf(page).getByRole("button", { name: "Save analyst record" })).toBeDisabled();
      expect(puts).toEqual([]);
      const kept = await other.evaluate(async (key) => {
        const server = await (await fetch("/api/investigations", { cache: "no-store" })).json();
        return JSON.stringify(server.records) + localStorage.getItem(key);
      }, RECORDS);
      expect(kept).toContain(OTHER_NOTE);
      expect(kept).not.toContain(NOTE);

      if (retry) {
        const sent = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/api/investigations"));
        await saveStatus(page).getByRole("button", { name: "Retry save" }).click();
        expect((await sent).postDataJSON().record.note).toBe(NOTE);
      } else {
        await saveStatus(page).getByRole("button", { name: "Use newer version" }).click();
        await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(OTHER_NOTE);
        await expect(saveStatus(page)).not.toContainText(NEWER);
        await expect(dialogOf(page).getByRole("button", { name: "Save analyst record" })).toBeEnabled();
      }
    });
  }

  test("a brief another tab saved is kept when this tab saves", async ({ page, context }) => {
    const other = await context.newPage();
    await openUploadedCase(page);
    await openUploadedCase(other);
    await dialogOf(other).getByRole("button", { name: "Generate Investigation Brief" }).click();
    await expect(dialogOf(other)).toContainText("Local evidence summary");
    await expect(saveStatus(other)).toHaveText("Saved on server");
    await expect(dialogOf(page)).toContainText("Local evidence summary");

    const sent = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/api/investigations"));
    await save(page);
    const record = (await sent).postDataJSON().record;
    expect(record.note).toBe(NOTE);
    expect(record.brief).toBeTruthy();
  });

  test("a brief generated after a failed save survives Retry and is sent by the next save", async ({ page }) => {
    await failBrowserWrites(page);
    await onPut(page, (route) => route.abort());
    await openUploadedCase(page);
    await save(page);
    await expectHeld(page, NOT_SAVED);
    await dialogOf(page).getByRole("button", { name: "Generate Investigation Brief" }).click();
    await expect(dialogOf(page)).toContainText("Local evidence summary");
    await expect(dialogOf(page)).toContainText("The new investigation brief is not saved");

    await page.unroute("**/api/investigations");
    await saveStatus(page).getByRole("button", { name: "Retry save" }).click();
    await expect(saveStatus(page)).toHaveText("Saved on server. This browser could not keep a copy.");
    await expect(dialogOf(page)).toContainText("Local evidence summary");

    const sent = page.waitForRequest((r) => r.method() === "PUT" && r.url().endsWith("/api/investigations"));
    await dialogOf(page).getByRole("button", { name: "Save analyst record" }).click();
    expect((await sent).postDataJSON().record.brief).toBeTruthy();
  });

  test("a save the server accepted before a newer one is a conflict, and a brief does not replace the newer note", async ({ page, context }) => {
    const other = await context.newPage();
    // The server handles this tab's save at once; only the reply is held back
    let deliver: (() => Promise<void>) | undefined;
    await onPut(page, async (route) => {
      const response = await route.fetch();
      deliver = () => route.fulfill({ response });
    });
    await openUploadedCase(page);
    await save(page);
    await expect.poll(() => Boolean(deliver)).toBe(true);
    await openUploadedCase(other);
    await saveInOtherTab(page, other);
    await deliver!();
    await expectHeld(page, NEWER);
    await expect(dialogOf(page)).not.toContainText("All analyst changes saved");

    const puts: string[] = [];
    page.on("request", (r) => {
      if (r.method() === "PUT") puts.push(r.url());
    });
    await dialogOf(page).getByRole("button", { name: "Generate Investigation Brief" }).click();
    await expect(dialogOf(page)).toContainText("Local evidence summary");
    await expectHeld(page, NEWER);
    expect(puts).toEqual([]);
    const stored = await other.evaluate((key) => localStorage.getItem(key), RECORDS);
    expect(stored).toContain(OTHER_NOTE);
    expect(stored).not.toContain(NOTE);
  });

  for (const [which, open, text] of [
    ["a different case", openOtherCase, NOT_SAVED],
    ["the same case", openUploadedCase, NEWER],
  ] as const) {
    test(`a save still in flight when ${which} is saved there fails with its text on screen`, async ({ page, context }) => {
      const other = await context.newPage();
      await failBrowserWrites(page);
      let held: Route | undefined;
      await onPut(page, async (route) => void (held = route));
      await openUploadedCase(page);
      await save(page);
      await expect(saveStatus(page)).toHaveText("Saving...");
      await open(other);
      await saveInOtherTab(page, other);
      await expect(dialogOf(page).getByLabel("Analyst note")).toHaveValue(NOTE);
      await held!.abort();
      await expectHeld(page, text);
    });
  }
});

test.describe("AI status on a phone", () => {
  // The second server has a fake key and a zero AI budget, which gives the longest status label.
  test.use({ baseURL: "http://localhost:3131", viewport: { width: 375, height: 800 }, hasTouch: true });

  test("is visible at 375px without overlap or horizontal scroll", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    const status = page.locator("header").getByRole("status");
    await expect(status).toBeVisible();
    await expect(status).toContainText("Gemini key configured (reachability not checked)");
    await expect(status.getByText("Configuration only", { exact: true })).toBeVisible();
    const text = (await status.boundingBox())!;
    const button = (await page.locator("header").getByRole("button", { name: "Load sample investigation" }).boundingBox())!;
    expect(text.y).toBeGreaterThanOrEqual(button.y + button.height);
    expect(text.x + text.width).toBeLessThanOrEqual(375);
    expect(await status.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
    const widths = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
    expect(widths[0]).toBeLessThanOrEqual(widths[1]);
  });
});
