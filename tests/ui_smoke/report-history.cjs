const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const job = {id:"example", title:"Пример реестра", status:"done", kind:"quick_inv", created_at:"2026-01-01",
  params:{}, rows:1, source_name:"Учёт", source_ids:[], created_by:"Тест", summary:{tables:[{title:"Оборудование",
    columns:[{key:"inv_no",title:"Инв. номер"},{key:"serial",title:"Серийный номер"}]}]}};
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390,1440]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(12000);
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      let listFailure = true, jobFailure = true, configured = false, checksFailure = true;
      await page.route("**/api/v1/**", async route => {
        const url = new URL(route.request().url()), path = url.pathname;
        const fail = () => route.fulfill({ status:503, json:{ detail:"Временный сбой" } });
        let json = {items:[],total:0};
        if (path.endsWith("/auth/me")) json = { user:{ id:"example", role:"admin", display_name:"Тест", is_admin:true, is_security:true },
          csrf_token:"example", site_name:"KAV Checker", activity_days:30, default_theme:"night" };
        if (configured && path.endsWith("/auth/sources")) json = {current:"demo", items:[{id:"demo", name:"Тест", is_active:true, features:{}}]};
        if (path.endsWith("/checks") && checksFailure) return fail();
        if (path.endsWith("/reports")) {
          if (listFailure) return fail();
          const second = url.searchParams.get("offset") === "50";
          json = {items:[second ? {...job, title:"Следующий отчёт"} : job],has_more:!second};
        }
        if (path.endsWith("/reports/example")) {
          if (jobFailure) return fail();
          json = job;
        }
        if (path.endsWith("/reports/example/rows")) json = {items:[{inv_no:"ИТ-001", serial:"SN-1"}], total:1};
        if (path.endsWith("/reports/example/rerun")) return fail();
        await route.fulfill({json});
      });
      const retry = page.getByRole("button",{name:"Повторить загрузку"});
      const link = page.getByRole("link",{name:job.title});
      await page.goto(base + "/reports");
      await retry.waitFor();
      assert.equal(await page.getByText("Отчётов ещё нет").count(),0);
      listFailure = false;
      await retry.click();
      await link.waitFor();
      await page.getByRole("button", { name: "Следующие" }).click();
      await page.getByRole("link", { name: "Следующий отчёт" }).waitFor();
      const sorted = page.waitForRequest(r => new URL(r.url()).searchParams.get("sort") === "rows");
      await page.getByRole("columnheader", { name: "Строк" }).click();
      assert.equal(new URL((await sorted).url()).searchParams.get("offset"),"0");
      await link.waitFor();
      await page.getByRole("button", {name: /Все фильтры/}).click();
      const byAuthor = page.waitForRequest(r => new URL(r.url()).searchParams.get("author") === "test*");
      await page.getByLabel("Автор", {exact:true}).fill("test*");
      await byAuthor;
      await page.locator('a[href*="history.csv"][href*="author=test"]').waitFor();
      const csv = new URL(await page.getByRole("link", { name:"Журнал CSV" }).getAttribute("href"), base);
      assert.equal(csv.searchParams.get("sort"), "rows");
      assert(!csv.searchParams.has("offset"));
      listFailure = true;
      await page.getByRole("button",{name:"Обновить историю"}).click();
      await page.getByText(/Показаны ранее полученные данные/).waitFor();
      assert(await link.isVisible());
      await link.click();
      await page.getByRole("heading",{name:"Отчёт",exact:true}).waitFor();
      await retry.waitFor();
      jobFailure = false;
      await retry.click();
      await page.getByText("ИТ-001").waitFor();
      assert.equal(await retry.count(),0);
      await page.getByLabel("Искать в столбце").selectOption("serial");
      const query = page.waitForRequest(r => new URL(r.url()).searchParams.get("q") === "SN-*");
      await page.getByLabel("Фильтр строк").fill("SN-*");
      assert.equal(new URL((await query).url()).searchParams.get("field"),"serial");
      await page.getByText("ИТ-001").waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.getByRole("button",{name:"Повторить",exact:true}).click();
      await page.getByText("Временный сбой").waitFor();
      if (width === 1440) {
        configured = true;
        listFailure = false;
        await page.goto(base + "/reports");
        await retry.waitFor();
        assert.equal(await page.getByText(/Настройте проверку слева/).count(),0);
        checksFailure = false;
        await retry.click();
        await page.getByText(/Настройте проверку слева/).waitFor();
        await page.getByRole("button",{name:"К истории отчётов"}).click();
        await link.waitFor();
      }
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
