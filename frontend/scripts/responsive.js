const fs = require("fs");
const path = require("path");
const puppeteer = require("puppeteer-core");

const VIEWPORTS = [
  ["320x568", 320, 568],
  ["360x800", 360, 800],
  ["375x812", 375, 812],
  ["390x844", 390, 844],
  ["430x932", 430, 932],
  ["600x960", 600, 960],
  ["768x1024", 768, 1024],
  ["1024x768", 1024, 768],
  ["1280x800", 1280, 800],
  ["1366x768", 1366, 768],
  ["1440x900", 1440, 900],
  ["1920x1080", 1920, 1080],
];

const TABS = ["analyze", "pipeline", "audit", "benchmark"];
// VIEWPORTS_ONLY=320x568,390x844 measures a subset while iterating; the full run is the
// default and is what the report cites.
const ONLY = (process.env.VIEWPORTS_ONLY || "").split(",").map((value) => value.trim()).filter(Boolean);
const BASE = process.env.BASE_URL || "http://127.0.0.1:3000";
const OUT = process.env.OUT_DIR || "/downloads/ag-vp";

async function measure(page) {
  return page.evaluate(() => {
    const docWidth = document.documentElement.scrollWidth;
    const viewport = window.innerWidth;
    const offenders = [];
    document.querySelectorAll("body *").forEach((element) => {
      const rect = element.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) return;
      const overflowsPage = rect.right > viewport + 1 || rect.left < -1;
      if (!overflowsPage) return;
      // A horizontally scrollable wrapper is allowed to hold wider content.
      let ancestor = element.parentElement;
      let insideScroller = false;
      while (ancestor) {
        const style = getComputedStyle(ancestor);
        if (style.overflowX === "auto" || style.overflowX === "scroll") {
          insideScroller = true;
          break;
        }
        ancestor = ancestor.parentElement;
      }
      if (insideScroller) return;
      offenders.push({
        tag: element.tagName.toLowerCase(),
        cls: (element.className && String(element.className).slice(0, 60)) || "",
        right: Math.round(rect.right),
        width: Math.round(rect.width),
      });
    });
    return {
      docWidth,
      viewport,
      horizontalOverflow: docWidth > viewport + 1,
      verticalScroll: document.documentElement.scrollHeight > window.innerHeight + 1,
      offenders: offenders.slice(0, 8),
      offenderCount: offenders.length,
      title: document.title,
      tabsVisible: document.querySelectorAll(".tabs__item").length,
    };
  });
}

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await puppeteer.launch({
    executablePath: "/usr/bin/google-chrome",
    headless: "new",
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--hide-scrollbars"],
  });
  const results = [];
  for (const [name, width, height] of VIEWPORTS.filter(([name]) => ONLY.length === 0 || ONLY.includes(name))) {
    for (const tab of TABS) {
      const page = await browser.newPage();
      await page.setViewport({ width, height, deviceScaleFactor: 1 });
      const consoleErrors = [];
      page.on("pageerror", (error) => consoleErrors.push(String(error).slice(0, 160)));
      let measurement = null;
      let lastError = null;
      for (let attempt = 0; attempt < 3 && !measurement; attempt += 1) {
        await page.goto(`${BASE}/#${tab}`, { waitUntil: "networkidle2", timeout: 45000 }).catch(() => {});
        await new Promise((resolve) => setTimeout(resolve, attempt === 0 ? 900 : 600));
        // Measure the loaded state, not the spinner. The benchmark tab fetches 429 rows and
        // renders its tables only after that lands; measuring before it does means the
        // widest content on the page is never exercised.
        if (tab === "benchmark") {
          await page.waitForSelector("table", { timeout: 45000 }).catch(() => {});
          await new Promise((resolve) => setTimeout(resolve, 400));
        }
        try {
          measurement = await measure(page);
        } catch (error) {
          // A frame can detach while the app is still settling; re-navigate and retry.
          lastError = String(error).slice(0, 160);
        }
      }
      if (!measurement) {
        measurement = {
          docWidth: 0,
          viewport: width,
          offenders: [],
          offenderCount: 1,
          tabsVisible: 0,
          title: "",
          measureError: lastError || "measure failed",
        };
      }
      results.push({ viewport: name, width, height, tab, ...measurement, consoleErrors });
      if (["320x568", "390x844", "768x1024", "1440x900"].includes(name)) {
        await page.screenshot({ path: path.join(OUT, `${name}-${tab}.png`) });
      }
      await page.close();
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "results.json"), JSON.stringify(results, null, 2));
  const failures = results.filter((row) => row.horizontalOverflow || row.offenderCount > 0 || row.consoleErrors.length);
  console.log(`checked ${results.length} viewport/tab combinations`);
  console.log(`clean: ${results.length - failures.length}`);
  for (const row of failures) {
    console.log(
      `FAIL ${row.viewport} ${row.tab}: docWidth=${row.docWidth} viewport=${row.viewport} offenders=${row.offenderCount} ${JSON.stringify(row.offenders.slice(0, 3))} ${row.consoleErrors.join("; ")}`
    );
  }
})();
