// Explorer smoke test: drives the real page in headless Chromium against a running
// explorer and checks, in the browser, one ZK proof, one receipt (including its ZK
// step), and that a tampered receipt fails.
//
//   npm ci --prefix apps/explorer/smoke
//   CHROME=/path/to/chrome node apps/explorer/smoke/smoke.mjs [http://localhost:8080/]
import puppeteer from "puppeteer-core";

const base = process.argv[2] ?? "http://localhost:8080/";
const chrome = process.env.CHROME ?? "google-chrome";
/// Per step: a Jolt verification takes about 1 s; the first one also loads the key.
const STEP_MS = 120_000;

const browser = await puppeteer.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox"] });
let failed = false;
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => console.error(`page error: ${error.message}`));

  // One ZK proof, from the proof chain page.
  await page.goto(`${base}#/proofs`);
  await page.waitForSelector(".zk-one", { timeout: STEP_MS });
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
} finally {
  await browser.close();
}
if (failed) {
  console.error("explorer smoke test FAILED");
  process.exit(1);
}
console.log("explorer smoke test passed");
