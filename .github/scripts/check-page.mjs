// Opens the built demo page, checks it shows the evidence, takes screenshots, and fails on serious accessibility findings.
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";

const axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js");
const [url, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
const errors = [];
for (const [w, h, name] of [[1440, 900, "desktop"], [390, 844, "phone"]]) {
  const p = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: w < 500 ? 2 : 1 });
  p.on("pageerror", (e) => errors.push(e.message));
  await p.goto(url);
  await p.waitForSelector("body[data-ready='1']");
  for (const text of ["TLS grade", "Brute force is banned in seconds", "Nightly encrypted backups that restore"]) await p.getByText(text).first().waitFor();
  await p.screenshot({ path: `${out}/${name}.png` });
  const [proven, all] = (await p.getAttribute("body", "data-proven")).split("/").map(Number);
  if (proven !== all || all < 14) errors.push(`${proven} of ${all} controls are proven by the evidence`);
  const width = await p.evaluate(() => document.documentElement.scrollWidth);
  if (width > w) errors.push(`page is ${width}px wide at ${w}px`);
  await p.addScriptTag({ path: axePath });
  const found = await p.evaluate(async () => (await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "best-practice"] }))
    .violations.filter((v) => ["serious", "critical"].includes(v.impact)).map((v) => `${v.id} (${v.nodes.length})`));
  if (found.length) errors.push(`axe at ${w}px: ${found.join("; ")}`);
  if (name === "desktop") {
    for (const id of ["tls", "lynis", "topology"]) { await p.locator(`#${id}`).scrollIntoViewIfNeeded(); await p.locator(`#${id}`).screenshot({ path: `${out}/${id}.png` }); }
    await p.locator(".control", { hasText: "Brute force" }).locator("summary").click();
    await p.locator(".control", { hasText: "Brute force" }).screenshot({ path: `${out}/attack.png` });
  }
}
await browser.close();
if (errors.length) { console.error(errors); process.exit(1); }
console.log("ok");
