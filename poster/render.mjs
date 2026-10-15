// Render poster.html to a print-ready A0 vector PDF and a preview PNG, and report any column whose
// content overflows (the poster is a fixed page, so overflow silently clips text).
//   node render.mjs            → revenant-poster-A0.pdf, revenant-poster-preview.png
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const puppeteer = require(
  process.env.PUPPETEER_CORE ||
    "C:/Users/Mohamed/AppData/Local/npm-cache/_npx/110f701c48e68d66/node_modules/puppeteer-core",
);
const CHROME =
  process.env.CHROME ||
  "C:/Users/Mohamed/.cache/hyperframes/chrome/chrome-headless-shell/win64-152.0.7977.30/chrome-headless-shell-win64/chrome-headless-shell.exe";

const here = path.dirname(fileURLToPath(import.meta.url));
const MM = 96 / 25.4; // CSS px per mm
const W = Math.round(841 * MM), H = Math.round(1189 * MM);

const browser = await puppeteer.launch({ executablePath: CHROME, args: ["--allow-file-access-from-files"] });
try {
  const page = await browser.newPage();
  await page.setViewport({ width: W, height: H, deviceScaleFactor: 1 });
  await page.goto(pathToFileURL(path.join(here, "poster.html")).href, { waitUntil: "networkidle0" });
  await page.evaluate(() => document.fonts.ready);

  const report = await page.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll(".col, header, .band, #poster")) {
      const over = el.scrollHeight - el.clientHeight;
      if (over > 1) out.push(`${el.className || el.id || el.tagName}: overflows by ${(over / (96 / 25.4)).toFixed(1)} mm`);
    }
    // free space left at the bottom of each column (positive = room to spare)
    const cols = [...document.querySelectorAll(".col")].map((c, i) => {
      const last = c.lastElementChild.getBoundingClientRect().bottom;
      return `col ${i + 1}: ${((c.getBoundingClientRect().bottom - last) / (96 / 25.4)).toFixed(1)} mm free`;
    });
    const fonts = [...document.fonts].filter((f) => f.status === "loaded").length;
    return { out, cols, fonts };
  });
  console.log(report.cols.join(" · "), `· fonts loaded: ${report.fonts}`);
  for (const line of report.out) console.log("⚠", line);

  await page.pdf({ path: path.join(here, "revenant-poster-A0.pdf"), width: "841mm", height: "1189mm",
    printBackground: true, preferCSSPageSize: true });
  await page.setViewport({ width: W, height: H, deviceScaleFactor: 0.5 });
  await page.screenshot({ path: path.join(here, "revenant-poster-preview.png") });
  console.log("✓ revenant-poster-A0.pdf + revenant-poster-preview.png");
} finally {
  await browser.close();
}
