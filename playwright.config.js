const { defineConfig } = require("@playwright/test");
const port = Number(process.env.PACKETSCOPE_E2E_PORT || 18765);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("PACKETSCOPE_E2E_PORT must be a valid TCP port");
}
const baseURL = `http://127.0.0.1:${port}`;
const externalServer = process.env.PACKETSCOPE_E2E_EXTERNAL_SERVER === "1";

module.exports = defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["html", { outputFolder: "test-artifacts/playwright-report", open: "never" }]],
  use: {
    baseURL,
    browserName: "chromium",
    ...(process.env.PACKETSCOPE_BROWSER_CHANNEL
      ? { channel: process.env.PACKETSCOPE_BROWSER_CHANNEL }
      : {}),
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    video: "off",
  },
  webServer: externalServer ? undefined : {
    command: `${process.env.PACKETSCOPE_PYTHON || (process.platform === "win32" ? "python" : "python3")} -m packetscope.cli serve --host 127.0.0.1 --port ${port}`,
    url: `${baseURL}/api/health`,
    reuseExistingServer: false,
    timeout: 15_000,
  },
  outputDir: "test-artifacts/playwright",
});
