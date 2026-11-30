import { defineConfig } from "@playwright/test";

const PORT = 3130;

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
  webServer: {
    command: `npm run build && npx next start -p ${PORT}`,
    url: `http://localhost:${PORT}`,
    reuseExistingServer: false,
    timeout: 300_000,
  },
});
