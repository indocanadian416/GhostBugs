// node tests/smoke.mjs chromium|firefox|webkit [screenshot folder]   (build _site first)
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
const pw = createRequire(process.env.PW_FROM || import.meta.url)("playwright");
const [name = "chromium", shots] = process.argv.slice(2);
const TYPES = {html: "text/html", css: "text/css", js: "text/javascript", json: "application/json", svg: "image/svg+xml", woff2: "font/woff2"};
const server = createServer(async (q, r) => {
  const p = new URL(q.url, "http://x").pathname.replace(/\/$/, "/index.html");
  try {
    let body = await readFile("_site" + p);
    if (p === "/data/data.json") {  // a script tag in a title must show as text
      const d = JSON.parse(body);
      d.cards[0].title = "<script>window.hacked=1</script><img src=x onerror=window.hacked=1>";
      body = JSON.stringify(d);
    }
    r.writeHead(200, {"Content-Type": TYPES[p.split(".").pop()]}).end(body);
  } catch { r.writeHead(404).end(); }
}).listen(0, "127.0.0.1");
await new Promise(r => server.once("listening", r));
const browser = await pw[name].launch();
const data = JSON.parse(await readFile("_site/data/data.json"));

async function run(width) {
  const page = await browser.newPage({viewport: {width, height: 850}}), errors = [];
  page.on("console", m => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", e => errors.push(String(e)));
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.waitForSelector("#list details");
  const sideways = () => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert.equal(await page.textContent("#total"), data.count.toLocaleString("en-US"));
  assert.equal(await page.locator("#list > li").count(), 30);
  assert.match(await page.textContent("#list .t >> nth=0"), /^<script>window\.hacked=1<\/script>/);
  assert.equal(await page.evaluate(() => window.hacked), undefined);
  await page.click("#list summary >> nth=0");
  await page.waitForSelector("#list dl dt");  // filled when the card's open event arrives
  assert.match(await page.textContent("#list dl >> nth=0"), /Fixed in.*Found at.*Other IDs.*First seen.*Original/s);
  assert.ok(await sideways() <= 0, "sideways scrolling");
  if (shots) await page.screenshot({path: `${shots}/${width}.png`});
  await page.click("#scanner");
  assert.equal(await page.locator("#list .empty").count(), 30);
  assert.equal(await page.textContent("#list .empty >> nth=0"), "No CVE number, nothing to match");
  await page.click("#ghost");
  assert.equal(await page.locator("#list .empty").count(), 0);
  await page.click("[data-f=exploit]");
  assert.equal(await page.locator("#list > li").count(), Math.min(30, data.cards.filter(c => c.exploit).length));
  await page.click("[data-f=all]");
  await page.fill("#run", "openbsd, no-such-thing");
  assert.ok((await page.locator("#list .p b").allTextContents()).every(t => /openbsd/i.test(t)));
  await page.fill("#run", "no-such-thing");
  assert.match(await page.textContent("#shown"), /does not mean the software is safe/);
  assert.ok(await sideways() <= 0, "sideways scrolling");
  assert.deepEqual(errors, []);
  console.log(`${name} ${width}px: ok`);
}
const results = await Promise.allSettled([390, 1280].map(run));
await browser.close();
server.close();
for (const r of results) if (r.status === "rejected") { console.error(r.reason); process.exitCode = 1; }
