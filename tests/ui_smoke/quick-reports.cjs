const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 850 } });
    page.setDefaultTimeout(10000);
    let requests = 0;
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    await page.route("**/api/v1/**", async route => {
      const path = new URL(route.request().url()).pathname;
      let json = { items: [], total: 0 };
      if (path.endsWith("/auth/me")) json = {
        user: { id: "example", role: "admin", display_name: "Тест", is_admin: true, is_security: true },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
      };
      if (path.endsWith("/auth/sources")) json = {
        current: "demo", items: [{ id: "demo", name: "Пример", is_active: true, features: {} }],
      };
      if (path.endsWith("/overview/attention")) json = { scope: { ok: 1, sources: 1 }, security: {}, totals: {} };
      if (path.endsWith("/reports")) {
        if (++requests === 1) return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
        const query = new URL(route.request().url()).searchParams;
        const record = { id: "example", title: "Тестовый отчёт", status: "running", created_at: "2026-01-01", params: {} };
        if (query.get("attention") === "true") {
          json = { items: [record], attention: { pending: { count: 2, title: record.title }, failed_day: { count: 1, title: "Сбой формирования" } } };
        } else {
          json = { items: [{ ...record, id: "previous", status: "failed", title: "Сбой формирования" }] };
        }
      }
      await route.fulfill({ json });
    });
    await page.goto(process.env.KC_URL ?? "http://127.0.0.1:44920");
    await page.getByText("Неполные данные · отчёты").waitFor();
    assert.equal(await page.locator(".qa-ok").count(), 0);
    assert.equal(requests, 1);
    await page.getByRole("button", { name: "Повторить загрузку" }).click();
    await page.getByText("Отчёты в работе", { exact: false }).waitFor();
    assert.equal(await page.locator('a[href$="/reports/example"]').count(), 2);
    assert.equal(requests, 2);
    assert.equal(await page.locator(".qa-tile").filter({hasText:"Отчёты в работе"}).locator(".qa-n").innerText(), "2");
    const opened = page.waitForRequest(r => new URL(r.url()).searchParams.get("status") === "failed_day");
    await page.getByRole("link", {name:/Отчёты с ошибкой за сутки/}).click();
    assert.equal(new URL((await opened).url()).searchParams.get("source_only"), "false");
    await page.getByRole("link", {name:"Сбой формирования"}).waitFor();
    assert.equal(await page.getByRole("combobox", {name:"Состояние", exact:true}).inputValue(), "failed_day");
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
