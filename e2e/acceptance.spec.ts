import { readFileSync } from "node:fs";
import { expect, test, type Download, type Page } from "@playwright/test";

// Synthetic data only: the committed mixed-upload fixture and logs generated below.
const MIXED = "public/samples/mixed-upload.log";
const NAME = "mixed-upload.log";
const mixedLines = readFileSync(MIXED, "utf8").split("\n").map((l) => l.replace(/\r$/, ""));

const KPIS = ["Parsed events", "Flagged events", "Ranked investigations"] as const;
const kpi = (page: Page, label: string) => page.locator(`[data-kpi="${label}"] [data-kpi-value]`);
const kpiValues = (page: Page) => Promise.all(KPIS.map((k) => kpi(page, k).innerText()));
const dialogOf = (page: Page) => page.getByRole("dialog");
const noteBox = (page: Page) => dialogOf(page).getByLabel("Analyst note");
const saveButton = (page: Page) => dialogOf(page).getByRole("button", { name: /Save analyst record|Saving/ });
const tab = (page: Page, name: string | RegExp) => page.getByRole("tab", { name });
const closeDetail = (page: Page) => page.getByRole("button", { name: "Close investigation details" }).click();
const openTopCase = (page: Page) => page.getByRole("button", { name: "Open investigation" }).first().click();

async function gotoHydrated(page: Page) {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
}

async function reload(page: Page) {
  await page.reload();
  await page.waitForLoadState("networkidle");
}

const upload = (page: Page, name: string, text?: string) =>
  page.getByLabel("Upload log file").setInputFiles(
    text === undefined ? MIXED : { name, mimeType: "text/plain", buffer: Buffer.from(text) },
  );

async function uploadMixed(page: Page) {
  await upload(page, NAME);
  await expect(page.getByTestId("import-summary-source")).toHaveText(NAME);
  await expect(kpi(page, "Parsed events")).toHaveText("11");
}

async function saveNote(page: Page, note: string) {
  await noteBox(page).fill(note);
  await saveButton(page).click();
  await expect(dialogOf(page).getByRole("status").filter({ hasText: /Saved|Not saved|No save confirmed/ })).toHaveText("Saved on server");
}

async function expectNoPageScroll(page: Page) {
  const widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBeLessThanOrEqual(widths.client);
}

const downloadBytes = async (download: Promise<Download>) => readFileSync((await (await download).path())!);

function parseCsv(text: string): string[][] {
  const rows: string[][] = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const row = rows[rows.length - 1];
    if (quoted) {
      if (c !== '"') row[row.length - 1] += c;
      else if (text[i + 1] === '"') row[row.length - 1] += text[++i];
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ",") row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[row.length - 1] += c;
  }
  return rows;
}

const sshLine = (i: number, user: string, ip = "198.51.100.77", verb = "Failed") =>
  `Mar 14 10:${String(Math.floor(i / 60) % 60).padStart(2, "0")}:${String(i % 60).padStart(2, "0")} w sshd[${i}]: ${verb} password for ${user} from ${ip} port 22 ssh2`;
const apacheLine = (i: number, path: string, ip: string) =>
  `${ip} - - [14/Mar/2026:11:${String(Math.floor(i / 60) % 60).padStart(2, "0")}:${String(i % 60).padStart(2, "0")} +0000] "GET ${path} HTTP/1.1" 200 12 "-" "Mozilla/5.0"`;

test("journey: upload, verify, investigate, decide, reload and export", async ({ page }) => {
  const scripts: string[] = [];
  page.on("dialog", (d) => {
    scripts.push(d.message());
    void d.dismiss();
  });
  await gotoHydrated(page);
  await uploadMixed(page);

  const counts = "13 input lines = 4 Apache + 7 SSH + 1 skipped + 1 blank";
  await expect(page.getByTestId("import-summary-counts")).toHaveText(counts);
  await expect(page.getByTestId("import-summary-status")).toHaveText("Some lines could not be parsed");
  await expect(page.getByTestId("import-summary-notes").locator("li")).toHaveText([
    "Parsed records with an unreadable timestamp: 1",
    "Parsed lines repeating an earlier line (each kept as a distinct event): 1",
  ]);
  await page.getByTestId("import-summary-skipped-toggle").click();
  const skipped = page.getByTestId("import-summary-skipped-row");
  await expect(skipped).toHaveCount(1);
  await expect(skipped).toContainText("Line 13:");
  await expect(skipped.locator("code")).toHaveText(mixedLines[12]);
  expect(mixedLines[12]).toContain("<script>alert(1)</script>");
  await expect(page.getByTestId("import-summary").locator("script")).toHaveCount(0);

  await expect(kpi(page, "Parsed events")).toHaveText("11");
  const before = await kpiValues(page);

  await openTopCase(page);
  const dialog = dialogOf(page);
  await dialog.getByRole("button", { name: "Show accepted login EVT-0007 in the event timeline" }).click();
  const row = dialog.locator("#evt-row-EVT-0007");
  await expect(row).toBeFocused();
  expect(mixedLines[6]).toContain("Accepted password for alice from 198.51.100.23");
  await expect(row.locator("td").first()).toHaveText("EVT-0007L7");
  await expect(row).toContainText("10:00:20");
  await expect(row).toContainText("alice");
  await expect(row.locator("td").nth(3)).toHaveText("accepted");
  const caseId = (await dialog.locator("span.font-mono").first().innerText()).trim();
  const sentence = (await dialog.locator("#login-links-heading").locator("..").locator("li p").first().innerText()).trim();
  expect(sentence).toContain("EVT-0007");

  await dialog.getByRole("button", { name: "Compare with another case" }).click();
  await expect(tab(page, "Compare Cases")).toHaveAttribute("aria-selected", "true");
  const caseA = page.getByLabel("Case A", { exact: false }).first();
  const caseB = page.getByRole("combobox", { name: /Case B/ });
  expect(await caseA.inputValue()).not.toBe(await caseB.inputValue());
  await expect(page.getByLabel("Overlapping metadata summary")).toContainText(caseId);

  await tab(page, /^Investigations/).click();
  await openTopCase(page);
  await dialog.getByRole("button", { name: "Generate Investigation Brief" }).click();
  await expect(dialog).toContainText("Local evidence summary");
  await expect(dialog).toContainText("0 rejected");

  const note = "Confirmed with synthetic owner; rotate alice credentials.";
  await dialog.getByRole("button", { name: "Status" }).click();
  await dialog.getByRole("option", { name: /Investigating/ }).click();
  await dialog.getByLabel("Qualitative disposition").fill("Needs further review");
  await saveNote(page, note);
  await closeDetail(page);

  await reload(page);
  await expect(page.getByTestId("import-summary-source")).toHaveText(NAME);
  await expect(page.getByTestId("import-summary-counts")).toHaveText(counts);
  expect(await kpiValues(page)).toEqual(before);
  await openTopCase(page);
  await expect(dialog.locator("span.font-mono").first()).toHaveText(caseId);
  await expect(noteBox(page)).toHaveValue(note);
  await expect(dialog.getByRole("button", { name: "Status" })).toHaveText("Investigating");
  await expect(dialog.getByLabel("Qualitative disposition")).toHaveValue("Needs further review");

  const eventIds = await dialog.locator('tr[id^="evt-row-"]').evaluateAll((rows) => rows.map((r) => r.id.slice(8)));
  expect(eventIds).toContain("EVT-0007");
  const download = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export Markdown (.md)" }).click();
  const markdown = (await downloadBytes(download)).toString("utf8");
  expect(markdown).toContain(`# Investigation Evidence Report: ${caseId}`);
  expect(markdown).toContain(`| Dataset Source | ${NAME} |`);
  expect(markdown).toContain(`**Total events in window:** ${eventIds.length}\n`);
  expect(markdown).toContain(`Event IDs in this investigation: ${eventIds.map((id) => `\`${id}\``).join(", ")}`);
  expect(markdown).toContain(sentence);
  expect(markdown).toContain(mixedLines[6]);
  expect(markdown).toMatch(/\| `EVT-0007` \| 7 \| [^|]*10:00:20[^|]*UTC[^|]*\|/);
  expect(markdown).toContain("- **Status:** Investigating");
  expect(markdown).toContain("- **Disposition:** Needs further review");
  expect(markdown).toContain(note);
  expect(scripts).toEqual([]);
});

test("failed uploads keep the previous dataset, counts and note", async ({ page }) => {
  await gotoHydrated(page);
  await uploadMixed(page);
  const before = await kpiValues(page);
  await openTopCase(page);
  await saveNote(page, "note that must survive bad uploads");
  await closeDetail(page);

  const expectPrevious = async () => {
    await expect(page.getByTestId("import-summary-source")).toHaveText(NAME);
    await expect(page.getByText(`Active dataset: ${NAME}`)).toBeVisible();
    expect(await kpiValues(page)).toEqual(before);
    await openTopCase(page);
    await expect(noteBox(page)).toHaveValue("note that must survive bad uploads");
    await closeDetail(page);
  };
  const error = page.getByTestId("input-error");
  const bad = [
    { name: "empty.log", text: "", message: "The selected file is empty." },
    { name: "prose.txt", text: "just some notes\nnothing here is a log record\n", message: "No supported records found in prose.txt." },
    { name: "huge.log", text: "x\n".repeat(20_001), message: "Input is 20,001 lines; the limit is 20,000." },
  ];
  for (const file of bad) {
    // Twice: choosing the same file again must fire again.
    for (let attempt = 0; attempt < 2; attempt++) {
      await upload(page, file.name, file.text);
      await expect(error).toContainText(file.message);
      await expect(error).toContainText("Your previous results are still shown.");
      if (file.name === "prose.txt") {
        await expect(page.getByTestId("import-failed-source")).toHaveText(file.name);
        await expect(page.getByTestId("import-failed-status")).toHaveText("No supported records found");
        await expect(page.getByTestId("import-failed-counts")).toHaveText(
          "2 input lines = 0 Apache + 0 SSH + 2 skipped + 0 blank",
        );
      } else {
        await expect(page.getByTestId("import-failed")).toHaveCount(0);
      }
      await expectPrevious();
      // A good upload in between clears the error, so the repeat cannot pass on a stale message.
      await uploadMixed(page);
      await expect(error).toHaveCount(0);
    }
    await upload(page, file.name, file.text);
    await expect(error).toContainText(file.message);
    await reload(page);
    await expectPrevious();
  }
});

test("exactly 20,000 lines are accepted, and a reload never shows mismatched counts", async ({ page }) => {
  test.setTimeout(150_000);
  await gotoHydrated(page);
  const text = Array.from({ length: 20_000 }, (_, i) =>
    apacheLine(i, `/page/${i}`, `10.0.${i % 20}.1`),
  ).join("\n") + "\n";
  await upload(page, "limit.log", text);
  await expect(kpi(page, "Parsed events")).toHaveText("20,000", { timeout: 90_000 });
  await expect(page.getByTestId("import-summary-counts")).toHaveText(
    "20,000 input lines = 20,000 Apache + 0 SSH + 0 skipped + 0 blank",
  );
  const before = await kpiValues(page);
  await tab(page, "Raw Events").click();
  await page.getByTestId("raw-search").fill("EVT-20000");
  await expect(page.getByTestId("raw-count")).toHaveText("Showing 1 of 20000 parsed events (filtered)");
  await expect(page.getByRole("cell", { name: "EVT-20000" })).toBeVisible();

  await reload(page);
  const notice = page.getByTestId("restore-notice");
  await expect(notice.or(page.getByTestId("import-summary"))).toBeVisible();
  if (await notice.isVisible()) {
    test.info().annotations.push({ type: "restore", description: "notice" });
    for (const label of KPIS) await expect(kpi(page, label)).toHaveText("—");
    await expect(page.getByTestId("import-summary")).toHaveCount(0);
  } else {
    expect(await kpiValues(page)).toEqual(before);
  }
});

test("a 1,500-line upload with 700 flagged lines keeps its counts after reload", async ({ page }) => {
  await gotoHydrated(page);
  const text = Array.from({ length: 1500 }, (_, i) =>
    i < 700
      ? apacheLine(i, `/p?id=${i}%20UNION%20SELECT%20password%20FROM%20users`, `203.0.113.${(i % 7) + 1}`)
      : apacheLine(i, `/ok/${i}`, `10.1.0.${(i % 5) + 1}`),
  ).join("\n");
  await upload(page, "mid.log", text);
  await expect(kpi(page, "Parsed events")).toHaveText("1,500");
  await expect(kpi(page, "Flagged events")).toHaveText("700");
  const before = await kpiValues(page);
  await reload(page);
  await expect(kpi(page, "Parsed events")).toHaveText("1,500");
  expect(await kpiValues(page)).toEqual(before);
  await expect(page.getByTestId("restore-notice")).toHaveCount(0);
});

test("history CSV and PDF exports are scoped, identified and formula-safe", async ({ page }) => {
  const user = '=HYPERLINK("http://example.invalid")';
  await gotoHydrated(page);
  await upload(page, "formula.log", Array.from({ length: 8 }, (_, i) => sshLine(i, user)).join("\n"));
  await expect(kpi(page, "Parsed events")).toHaveText("8");
  const flagged = Number(await kpi(page, "Flagged events").innerText());
  expect(flagged).toBeGreaterThan(0);
  await tab(page, "Scan History").click();
  await expect(page.getByTestId("history-export-help")).toContainText("only the flagged events");

  let download = page.waitForEvent("download");
  await page.getByRole("button", { name: "CSV" }).first().click();
  const [head, ...rows] = parseCsv((await downloadBytes(download)).toString("utf8"));
  const col = (name: string) => {
    expect(head).toContain(name);
    return head.indexOf(name);
  };
  const eventIdCol = col("event_id");
  const datasetCol = col("dataset");
  expect(rows).toHaveLength(flagged);
  for (const r of rows) {
    expect(r).toHaveLength(head.length);
    expect(r[col("export_scope")]).toBe(`${rows.length} of ${flagged} flagged events stored in history`);
    expect(r[datasetCol]).toBe("formula.log");
    expect(r[eventIdCol]).toMatch(/^EVT-000[1-8]$/);
    expect(r[col("username")]).toBe(`'${user}`);
    expect(r.some((cell) => /^[=+\-@]/.test(cell))).toBe(false);
  }

  download = page.waitForEvent("download");
  await page.getByRole("button", { name: "PDF" }).first().click();
  const pdf = (await downloadBytes(download)).toString("latin1");
  expect(pdf.startsWith("%PDF")).toBe(true);
  expect(pdf).toContain("Dataset: formula.log");
  expect(pdf).toContain(`(${rows[0][eventIdCol]})`);
});

test("a slow save cannot overwrite a newer edit", async ({ page }) => {
  await gotoHydrated(page);
  await uploadMixed(page);
  let olderBody: string | null = null;
  let released = false;
  await page.route("**/api/investigations", async (route) => {
    if (route.request().method() !== "PUT" || olderBody !== null) return route.continue();
    olderBody = route.request().postData();
    await new Promise((resolve) => setTimeout(resolve, 2000));
    released = true;
    await route.continue();
  });
  await openTopCase(page);
  await noteBox(page).fill("note A");
  await saveButton(page).click();
  await noteBox(page).fill("note B");
  // The UI serialises saves: Save stays disabled while A is in flight, and B is not clobbered.
  await expect(saveButton(page)).toBeDisabled();
  expect(released).toBe(false);
  await expect(saveButton(page)).toBeEnabled();
  await expect(noteBox(page)).toHaveValue("note B");
  await expect(dialogOf(page)).toContainText("Unsaved changes");
  await saveNote(page, "note B");

  // Replay A as it was stamped before B: the server must reject it as stale.
  const replay = await page.request.put("/api/investigations", {
    headers: { "content-type": "application/json" },
    data: olderBody!,
  });
  const reply = await replay.json();
  expect(reply).toMatchObject({ stale: true, workspace: "existing", record: { note: "note B" } });

  await reload(page);
  await openTopCase(page);
  await expect(noteBox(page)).toHaveValue("note B");
});

test("a late AI brief keeps a note saved while it was loading", async ({ page }) => {
  // The server key and the provider reply are both mocked; nothing leaves the machine.
  await page.route("**/api/health", (route) => route.fulfill({ json: { status: "ok", providers: { gemini: true } } }));
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  let requested = false;
  await page.route("**/api/brief", async (route) => {
    requested = true;
    await held;
    await route.fulfill({
      json: {
        mode: "gemini",
        label: "Mocked late brief",
        factsSource: "code",
        generatedAt: "2026-03-14T10:00:00.000Z",
        observedFacts: [],
        possibleInterpretation: [],
        missingEvidence: [],
        nextManualCheck: [],
        citationCheck: { valid: true, verifiedEventIds: [], verifiedMetrics: [], rejectedEventIds: [], strippedStatements: 0 },
      },
    });
  });
  await gotoHydrated(page);
  await uploadMixed(page);
  await openTopCase(page);
  const dialog = dialogOf(page);
  await dialog.getByRole("button", { name: "Generate Investigation Brief" }).click();
  await expect.poll(() => requested).toBe(true);
  await dialog.getByRole("button", { name: "Status" }).click();
  await dialog.getByRole("option", { name: /Investigating/ }).click();
  await saveNote(page, "note B");
  const briefSaved = page.waitForResponse((r) => r.url().endsWith("/api/investigations") && r.request().method() === "PUT");
  release();
  await expect(dialog).toContainText("Mocked late brief");
  await briefSaved;

  await reload(page);
  await openTopCase(page);
  await expect(noteBox(page)).toHaveValue("note B");
  await expect(dialog.getByRole("button", { name: "Status" })).toHaveText("Investigating");
  await expect(dialog).toContainText("Mocked late brief");
});

test("unsaved edits are only discarded after confirmation", async ({ page }) => {
  await gotoHydrated(page);
  await uploadMixed(page);
  await openTopCase(page);
  await noteBox(page).fill("draft");
  page.once("dialog", (d) => void d.dismiss());
  await closeDetail(page);
  await expect(noteBox(page)).toHaveValue("draft");
  page.once("dialog", (d) => void d.accept());
  await closeDetail(page);
  await expect(dialogOf(page)).toHaveCount(0);
});

test("queue and raw-event filters, drawer focus and tab keys", async ({ page }) => {
  await gotoHydrated(page);
  await uploadMixed(page);
  const queueCount = page.getByTestId("queue-count");
  const unfiltered = await queueCount.innerText();
  for (const q of ["alice", "198.51.100.23", "SSH-001", "EVT-0007"]) {
    await page.getByTestId("queue-search").fill(q);
    await expect(queueCount).toContainText(/^Showing 1 of \d+ investigations/);
    await expect(queueCount).toContainText(`filtered by “${q}”`);
  }
  await page.getByTestId("queue-search").fill("no-such-thing");
  await expect(queueCount).toContainText(/^Showing 0 of \d+ investigations and 0 of/);
  await page.getByTestId("queue-reset").click();
  await expect(queueCount).toHaveText(unfiltered);
  await expect(page.getByTestId("queue-search")).toHaveValue("");

  await tab(page, "Raw Events").click();
  await page.getByTestId("raw-search").fill("alice");
  await page.getByTestId("raw-flagged-toggle").check();
  const filtered = await page.getByTestId("raw-count").innerText();
  expect(filtered).toContain("(filtered)");
  await tab(page, "Scan History").click();
  await tab(page, "Raw Events").click();
  const expectFilters = async () => {
    await expect(page.getByTestId("raw-search")).toHaveValue("alice");
    await expect(page.getByTestId("raw-flagged-toggle")).toBeChecked();
    await expect(page.getByTestId("raw-count")).toHaveText(filtered);
  };
  await expectFilters();
  const row = page.locator("tbody tr").first();
  await row.focus();
  await page.keyboard.press("Enter");
  await expect(dialogOf(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialogOf(page)).toHaveCount(0);
  await expect(row).toBeFocused();
  await expectFilters();
  await page.getByTestId("raw-reset").click();
  await expect(page.getByTestId("raw-count")).toHaveText("Showing 11 of 11 parsed events");

  await tab(page, "Raw Events").focus();
  await page.keyboard.press("Home");
  await expect(tab(page, /^Investigations/)).toBeFocused();
  await expect(tab(page, /^Investigations/)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("End");
  await expect(tab(page, "Scan History")).toBeFocused();
  await expect(tab(page, "Scan History")).toHaveAttribute("aria-selected", "true");
});

test("the evaluation tab shows both sections, the C2 scenario and a missed detection", async ({ page }) => {
  await gotoHydrated(page);
  await tab(page, "Model Evaluation").click();
  await expect(page.getByTestId("eval-line")).toBeVisible();
  const incident = page.getByTestId("eval-incident");
  await expect(incident).toBeVisible();
  await page.getByTestId("eval-scenario-select").selectOption("C2");
  await expect(page.getByTestId("eval-scenario-select")).toHaveValue("C2");
  await expect(incident).toContainText("data/eval-incidents/C2.log");
  await expect(page.getByTestId("eval-miss")).toBeVisible();
  await expect(page.getByTestId("eval-miss")).toContainText("Not flagged");
});

test("upload, raw events, history and evaluation fit at 375px", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await gotoHydrated(page);
  await uploadMixed(page);
  await page.getByTestId("import-summary-skipped-toggle").click();
  await expectNoPageScroll(page);
  await openTopCase(page);
  await dialogOf(page).getByRole("button", { name: "Show accepted login EVT-0007 in the event timeline" }).click();
  const row = dialogOf(page).locator("#evt-row-EVT-0007");
  await expect(row).toBeFocused();
  await expect(row).toBeInViewport();
  await expectNoPageScroll(page);
  await closeDetail(page);
  for (const name of ["Raw Events", "Scan History", "Model Evaluation"]) {
    await tab(page, name).click();
    await expect(page.getByRole("tabpanel")).not.toBeEmpty();
    await expectNoPageScroll(page);
  }
});

test("a rejected analysis shows the server's message and keeps the previous investigation", async ({ page }) => {
  await gotoHydrated(page);
  await uploadMixed(page);
  const before = await kpiValues(page);
  const error = page.getByTestId("input-error");
  let reply = { status: 429, message: "" };
  await page.route("**/api/analyze", (route) => route.fulfill({ status: reply.status, json: { error: reply.message } }));
  const expectKept = async () => {
    await expect(error).toHaveText(`${reply.message} Your previous results are still shown.`);
    await expect(page.getByText(`Active dataset: ${NAME}`)).toBeVisible();
    expect(await kpiValues(page)).toEqual(before);
  };

  for (const [status, message] of [
    [429, "Too many log analyses from your network. Wait 30 seconds and try again."],
    [413, "The upload is too large for the server to accept. Upload a smaller excerpt."],
  ] as const) {
    reply = { status, message };
    await upload(page, `rejected-${status}.log`, sshLine(1, "alice"));
    await expectKept();
  }

  reply = { status: 429, message: "The server is receiving too many log analyses right now. Wait 12 seconds and try again." };
  await page.getByRole("button", { name: "Compare shared Wi-Fi logins" }).first().click();
  await expectKept();
});

const platformError = (status: number) => ({ status, contentType: "text/html", body: "<html><body>Platform error</body></html>" });
const TOO_LARGE = "The request was larger than the hosting platform or server accepts (413).";
const TOO_MANY = "Too many requests (429). Try again later.";

test("platform 413 and 429 pages keep the open case and its unsaved note", async ({ page }) => {
  await page.route("**/api/health", (route) => route.fulfill({ json: { status: "ok", providers: { gemini: true } } }));
  let status = 413;
  for (const path of ["brief", "playbook"]) {
    await page.route(`**/api/${path}`, (route) => route.fulfill(platformError(status)));
  }
  await page.route("**/api/analyze", (route) =>
    route.request().postData()?.includes("rejected") ? route.fulfill(platformError(status)) : route.continue(),
  );
  await gotoHydrated(page);
  await uploadMixed(page);
  const before = await kpiValues(page);
  await openTopCase(page);
  const dialog = dialogOf(page);
  await noteBox(page).fill("unsaved draft");

  for (const [code, message] of [[413, TOO_LARGE], [429, TOO_MANY]] as const) {
    status = code;
    await upload(page, `rejected-${code}.log`, sshLine(1, "rejected"));
    await expect(page.getByTestId("input-error")).toHaveText(`${message} Your previous results are still shown.`);
    await expect(noteBox(page)).toHaveValue("unsaved draft");
    expect(await kpiValues(page)).toEqual(before);

    await dialog.getByRole("button", { name: /^(Generate|Regenerate) Investigation Brief$/ }).click();
    await expect(dialog.getByRole("alert").filter({ hasText: message })).toBeVisible();
    await expect(noteBox(page)).toHaveValue("unsaved draft");
  }
  await dialog.getByRole("button", { name: "Generate Local Summary" }).click();
  await expect(dialog).toContainText("Local evidence summary");
  await expect(noteBox(page)).toHaveValue("unsaved draft");

  page.once("dialog", (d) => void d.accept());
  await closeDetail(page);
  await tab(page, "Raw Events").click();
  await page.getByTestId("raw-flagged-toggle").check();
  for (const [code, message] of [[413, TOO_LARGE], [429, TOO_MANY]] as const) {
    status = code;
    await page.locator("tbody tr").first().click();
    await expect(dialog.getByRole("alert")).toContainText(message);
    await expect(dialog).toContainText("The detection data above is still valid.");
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  }
  await expect(page.getByTestId("raw-flagged-toggle")).toBeChecked();
});

test.describe("with the server AI budget exhausted", () => {
  test.use({ baseURL: "http://localhost:3131" });

  test("the real server falls back to local output and says why", async ({ page }) => {
    await gotoHydrated(page);
    const status = page.locator("header").getByRole("status");
    await expect(status).toHaveText(
      "local engine ready · Gemini key configured (reachability not checked)Configuration only",
    );
    await uploadMixed(page);
    await openTopCase(page);
    const dialog = dialogOf(page);
    const briefReply = page.waitForResponse("**/api/brief");
    await dialog.getByRole("button", { name: "Generate Investigation Brief" }).click();
    expect((await (await briefReply).json()).mode).toBe("local");
    await expect(dialog).toContainText("Local evidence summary");
    await expect(dialog).toContainText("AI request budget reached for this server (0 per day), showing local evidence summary");

    page.once("dialog", (d) => void d.accept());
    await closeDetail(page);
    await tab(page, "Raw Events").click();
    await page.getByTestId("raw-flagged-toggle").check();
    await page.locator("tbody tr").first().click();
    await expect(dialog).toContainText("Engine: Offline MITRE Playbook");
    await expect(dialog.getByRole("status").filter({ hasText: "AI request budget reached" })).toHaveText(
      "AI request budget reached for this server (0 per day), showing offline playbook",
    );
  });
});
