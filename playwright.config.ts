import { defineConfig } from "@playwright/test";

const PORT = 3130;
// Same build, with a fake Gemini key and a zero AI budget, so no provider request can be made.
const NO_BUDGET_PORT = 3131;

export default defineConfig({
  testDir: "e2e",
  outputDir: "node_modules/.cache/playwright-results",
  reporter: "list",
  workers: 1,
  use: {
    baseURL: `http://localhost:${PORT}`,
    // Uses the installed Microsoft Edge so no browser download is needed.
    channel: "msedge",
  },
  // Playwright starts these in order, each after the previous URL answers, so the build exists for the second one.
  // The blank keys override .env files, so a developer's real keys are never used.
  webServer: [
    {
      command: `npm run build && npx next start -p ${PORT}`,
      url: `http://localhost:${PORT}`,
      reuseExistingServer: false,
      timeout: 300_000,
      env: { GEMINI_API_KEY: "", GROQ_API_KEY: "" },
    },
    {
      command: `npx next start -p ${NO_BUDGET_PORT}`,
      url: `http://localhost:${NO_BUDGET_PORT}`,
      reuseExistingServer: false,
      timeout: 60_000,
      env: { GEMINI_API_KEY: "e2e-fake-key-not-real", GROQ_API_KEY: "", AI_DAILY_LIMIT: "0" },
    },
  ],
});
