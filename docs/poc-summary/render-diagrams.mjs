// Renders diagrams/*.mmd to diagrams/*.png using a locally installed Chrome (no browser download).
// Set CHROME_PATH if Chrome is somewhere else.
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import puppeteer from "puppeteer-core";

const here = fileURLToPath(new URL(".", import.meta.url));
const chrome = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

export async function renderDiagrams() {
  const browser = await puppeteer.launch({ executablePath: chrome, headless: true, args: ["--allow-file-access-from-files"] });
  try {
    for (const file of readdirSync(`${here}diagrams`).filter((f) => f.endsWith(".mmd")).sort()) {
      const name = file.replace(/\.mmd$/, "");
      const page = await browser.newPage();
      await page.setViewport({ width: 1400, height: 900, deviceScaleFactor: 2 });
      await page.goto(pathToFileURL(`${here}page.html`).href);
      await page.waitForFunction("typeof mermaid !== 'undefined'");
      await page.evaluate(async (source) => {
        mermaid.initialize({
          startOnLoad: false, theme: "default", securityLevel: "strict",
          fontFamily: "Helvetica, Arial, sans-serif",
          themeVariables: { fontFamily: "Helvetica, Arial, sans-serif", fontSize: "16px" },
          sequence: { useMaxWidth: false, wrap: false, noteAlign: "center", actorMargin: 40, noteMargin: 14, messageMargin: 34, boxMargin: 10 },
          flowchart: { useMaxWidth: false, htmlLabels: true, wrappingWidth: 480, nodeSpacing: 30, rankSpacing: 36 },
        });
        const { svg } = await mermaid.render("d", source);
        document.getElementById("out").innerHTML = svg;
      }, readFileSync(`${here}diagrams/${file}`, "utf8"));
      await (await page.$("#out")).screenshot({ path: `${here}diagrams/${name}.png` });
      await page.close();
      console.log("rendered", name);
    }
  } finally {
    await browser.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await renderDiagrams();
