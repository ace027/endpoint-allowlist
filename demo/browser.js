// Shows the admin screen. Reads one command per line and answers each.
const { chromium } = require("playwright-core");
(async () => {
  const [, , url, token, folder] = process.argv;
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const page = await browser.newPage({ viewport: { width: 900, height: 720 }, deviceScaleFactor: 2, ignoreHTTPSErrors: true });
  page.setDefaultTimeout(20000);
  await page.goto(url);
  await page.fill("input[name=token]", token);
  await page.click("button.main");
  await page.waitForSelector("text=Sign out");
  console.log("ok");
  for await (const line of require("readline").createInterface({ input: process.stdin })) {
    const [what, ...rest] = line.split("|");
    try {
      if (what === "open") { await page.goto(`${url}/#${rest[0]}`); await page.reload(); await page.waitForTimeout(1500); }
      if (what === "click") { await page.click(rest[0]); await page.waitForTimeout(1000); }
      if (what === "see") { await page.locator(rest[0]).first().scrollIntoViewIfNeeded(); }
      if (what === "shot") await page.screenshot({ path: `${folder}/${rest[0]}.png` });
      if (what === "whole") await page.screenshot({ path: `${folder}/${rest[0]}.png`, fullPage: true });
      console.log("ok");
    } catch (error) { console.log(error.message.split("\n")[0]); }
  }
  await browser.close();
})();
