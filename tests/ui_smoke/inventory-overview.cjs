const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const by_cls = [
  { cls: "laptop", name: "Ноутбук", n: 224, incomplete: 11, no_serial: 5, duplicate_serial: 2, no_cost: 21 },
  { cls: "monitor", name: "Монитор", n: 136, incomplete: 41, no_serial: 18, duplicate_serial: 4, no_cost: 75 },
  { cls: "server", name: "Физический сервер", n: 40, incomplete: 0, no_serial: 0, duplicate_serial: 0, no_cost: 10 },
];
const stats = { total: 410, active: 400, cost_text: "15 780 200,00", computers: 264, ksc_linked: 257,
  ksc_unlinked: 7, ksc_lost: 0, complete: 348, incomplete: 52, no_resp: 31, no_location: 10, no_owner: 6,
  no_serial: 23, no_cost: 106, duplicate_serial: 6, warranty_soon: 9, in_transit: 4, stale: 0 };
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(12000);
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      let release;
      const slowResponse = new Promise(resolve => { release = resolve; });
      await page.route("**/api/v1/**", async route => {
        const path = new URL(route.request().url()).pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: "example", role: "admin", display_name: "Тест", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = { refs: [], zones: [], perms: ["create", "edit", "location", "people", "docs", "count", "writeoff"],
          props: [], roles: {}, cls: { laptop: "Ноутбук", monitor: "Монитор" }, st: { use: "В эксплуатации" }, settings: {} };
        if (path.endsWith("/inv/overview")) json = {
          stats, by_cls, by_st: [{ st:"use",name:"В эксплуатации",n:362 },{ st:"stock",name:"На складе",n:38 },{ st:"writeoff",name:"Списано",n:10 }],
          docs_open: [{ kind:"move",name:"Перемещение",n:4 }], counts_open: 2, recent: [], cfg: { warranty_days: 30, license_days: 15, stale_days: 90 },
          repair_open: 0, repair_long: 0, transit_late: 1, licenses_soon: 5, licenses_expired: 2,
        };
        if (path.endsWith("/inv/lookup")) {
          const code = new URL(route.request().url()).searchParams.get("code");
          if (code === "OLD") await slowResponse;
          json = { id:code === "OLD" ? 1 : 2, inv_no:code, label:"Монитор", st_cls:"use", cls:"monitor" };
        }
        if (path.endsWith("/inv/assets/1")) json = { id: 1, inv_no:"ИТ-001", label:"Тестовый монитор", cls:"monitor", st_cls:"use", serial:"",
          can:{edit:true,location:false,people:false}, version:3, props_text:{}, props:{}, children:[], licenses:[], files:[], docs:[], cost:0 };
        await route.fulfill({ json });
      });
      await page.goto(base + "/inventory");
      await page.getByText("Заполнение карточек").waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.getByRole("button", { name: "Показать все", exact: true }).click();
      await page.getByText("Открытые ремонты").waitFor();
      const request = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/inv/assets"));
      await page.getByRole("row").filter({hasText:"Монитор"}).getByRole("link",{name:"4", exact:true}).click();
      const params = new URL((await request).url()).searchParams;
      assert.deepEqual(["cls","st","quality","sort"].map(k=>params.get(k)), ["monitor","active","duplicate_serial","serial"]);
      await page.goto(base + "/inventory/assets/1");
      await page.getByRole("button", {name:"Заполнить пропуски · 1"}).click();
      await page.getByRole("button",{name:"Сохранить",exact:true}).click();
      await page.getByText("Заполните хотя бы одно поле.").waitFor();
      await page.getByLabel("Серийный номер").fill("EXAMPLE-001");
      assert.equal(await page.getByLabel("Стоимость, ₽").count(),0);
      const saved = page.waitForRequest(r=>r.method()==="PUT" && r.url().endsWith("/inv/assets/1"));
      await page.getByRole("button",{name:"Сохранить",exact:true}).click();
      const body = (await saved).postDataJSON();
      assert.deepEqual(body.data, { serial:"EXAMPLE-001" });
      assert.equal(body.version,3);
      // Запоздалый ответ не заменяет карточку последней считанной этикетки.
      await page.goto(base + "/inventory/scan");
      const code = page.getByLabel("Код или номер");
      const lookup = page.waitForRequest(r => r.url().includes("code=OLD"));
      const received = page.waitForResponse(r => r.url().includes("code=OLD"));
      await code.fill("OLD"); await code.press("Enter"); await lookup;
      await code.fill("NEW"); await code.press("Enter");
      const hit = page.locator(".inv-scan-hit .inv-card-no");
      await hit.waitFor();
      release();
      await (await received).finished();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.equal(await hit.textContent(),"NEW");
      await code.fill("LOC:1"); await code.press("Enter");
      await page.getByText(/Это этикетка помещения/).waitFor();
      assert.equal(await hit.count(),0);
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => {console.error(err); process.exitCode = 1;});
