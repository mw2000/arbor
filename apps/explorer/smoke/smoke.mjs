// Explorer smoke test: drives the real page in headless Chromium against a running
// explorer and checks, in the browser, one ZK proof, one receipt (including its ZK
// step), and that a tampered receipt fails.
//
//   npm ci --prefix apps/explorer/smoke
//   CHROME=/path/to/chrome node apps/explorer/smoke/smoke.mjs [http://localhost:8080/]
//
// On failure it writes page.png, page.txt, and console.log to $SMOKE_OUT
// (default /tmp/explorer-smoke), which CI uploads.
import { mkdirSync, writeFileSync } from "node:fs";
import puppeteer from "puppeteer-core";

const base = process.argv[2] ?? "http://localhost:8080/";
const chrome = process.env.CHROME ?? "google-chrome";
const out = process.env.SMOKE_OUT ?? "/tmp/explorer-smoke";
/// Per step: a Jolt verification takes about 1 s; the first one also loads the key.
const STEP_MS = 120_000;

const browser = await puppeteer.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox"] });
const consoleLines = [];
let failed = false;
const page = await browser.newPage();
page.on("console", (message) => consoleLines.push(`${message.type()}: ${message.text()}`));
page.on("pageerror", (error) => {
  consoleLines.push(`pageerror: ${error.message}`);
  console.error(`page error: ${error.message}`);
});
page.on("requestfailed", (request) => consoleLines.push(`requestfailed: ${request.url()} ${request.failure()?.errorText}`));
page.on("response", (response) => {
  if (response.status() >= 400) consoleLines.push(`http ${response.status()}: ${response.url()}`);
});
try {
  // One ZK proof, from the proof chain page. The page retries an unavailable upstream on its
  // own (shown as .retrying); any other load error is final, so stop on it with its text.
  await page.goto(`${base}#/proofs`);
  const loaded = await page.waitForFunction(
    () => {
      if (document.querySelector(".zk-one")) return "ok";
      const error = document.querySelector("#page > .verdict.fail");
      return error && !document.querySelector("#page .retrying") && error.innerText;
    },
    { timeout: STEP_MS },
  );
  const loadError = await loaded.jsonValue();
  if (loadError !== "ok") throw new Error(`proofs page failed to load: ${loadError}`);
  const id = await page.$eval(".zk-one", (button) => button.dataset.id);
  const started = Date.now();
  await page.click(".zk-one");
  const zk = await page.waitForFunction(
    (slot) => {
      const text = document.querySelector(slot)?.innerText ?? "";
      return /✓|✗/.test(text) && text;
    },
    { timeout: STEP_MS },
    `#zk-${id}`,
  );
  const zkText = await zk.jsonValue();
  console.log(`proof ${id}: ${zkText} (${Date.now() - started} ms with key load)`);
  if (!zkText.startsWith("✓ zk_proof")) failed = true;

  // One receipt, verified with its ZK step.
  const receipt = async (tamper) => {
    // A fresh load each run: a hash change alone keeps the last run's receipt text.
    await page.goto("about:blank");
    await page.goto(`${base}#/receipt`);
    await page.waitForSelector("#sample", { timeout: STEP_MS });
    await page.click("#sample-go");
    await page.waitForFunction(() => document.querySelector("#receipt-text").value.length > 0, { timeout: STEP_MS });
    if (tamper) {
      await page.$eval("#receipt-text", (area) => {
        const parsed = JSON.parse(area.value);
        parsed.nonce = (parsed.nonce[0] === "0" ? "1" : "0") + parsed.nonce.slice(1);
        area.value = JSON.stringify(parsed);
      });
    }
    // Clear any earlier verdict so the wait below sees this run's.
    await page.$eval("#result", (result) => (result.innerHTML = ""));
    await page.click("#verify");
    await page.waitForSelector("#result .verdict", { timeout: STEP_MS });
    return page.$eval("#result", (result) => ({
      verdict: result.querySelector(".verdict").innerText,
      steps: [...result.querySelectorAll(".step")].map((step) => `${step.className.replace("step ", "")}: ${step.innerText.replace(/\s+/g, " ")}`),
    }));
  };
  const good = await receipt(false);
  console.log(`receipt: ${good.verdict}\n  ${good.steps.join("\n  ")}`);
  const zkStep = good.steps.find((step) => step.includes("zero-knowledge"));
  if (!good.verdict.startsWith("✓") || !zkStep?.startsWith("pass")) failed = true;

  const bad = await receipt(true);
  console.log(`tampered receipt: ${bad.verdict}`);
  if (!bad.verdict.startsWith("✗")) failed = true;
} catch (error) {
  console.error(error);
  failed = true;
}
if (failed) {
  mkdirSync(out, { recursive: true });
  await page.screenshot({ path: `${out}/page.png`, fullPage: true }).catch(() => {});
  writeFileSync(`${out}/page.txt`, `${page.url()}\n\n${await page.$eval("body", (b) => b.innerText).catch((e) => String(e))}`);
  writeFileSync(`${out}/console.log`, consoleLines.join("\n") + "\n");
  console.error(`diagnostics in ${out}`);
}
await browser.close();
if (failed) {
  console.error("explorer smoke test FAILED");
  process.exit(1);
}
console.log("explorer smoke test passed");
