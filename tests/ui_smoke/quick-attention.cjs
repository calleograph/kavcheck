// Проверяем одинаковую область счётчика, ссылки и конструктора отчётов.
const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1366, height: 768 } });
    page.setDefaultTimeout(10000);
    const errors = [], sourceCalls = [];
    let security = true, attempts = 0;
    page.on("pageerror", e => errors.push(e.message));
    await page.route("**/api/v1/**", async route => {
      const url = new URL(route.request().url()), path = url.pathname;
      let json = { items: [], total: 0 };
      if (path.endsWith("/auth/me")) json = {
        user: { id: "example", role: security ? "security" : "viewer", display_name: "Тест" },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 14, default_theme: "night",
      };
      if (path.endsWith("/auth/sources")) json = {
        current: "first", items: ["first", "second"].map(id => ({ id, name: id, is_active: true, features: {} })),
      };
      if (path.endsWith("/overview/attention")) json = { scope: { ok: 1, sources: 1 }, security: {}, totals: { license_expired: 4 } };
      if (path.endsWith("/inv/attention")) {
        sourceCalls.push(url.searchParams.get("ksc_source_id"));
        json = { owner_missing: 2, incomplete: sourceCalls.at(-1) ? 5 : 8 };
      }
      if (path.endsWith("/adaudit/attention")) {
        if (++attempts === 1) return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
        json = { run_id: "example-run", run_at: "2026-01-01T10:00:00Z", priority: 12, reopened: 1 };
      }
      if (path.endsWith("/quick/preview")) return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
      await route.fulfill({ json });
    });
    const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
    const panel = page.locator(".qa-att");
    const button = name => panel.getByRole("button", { name, exact: true });
    async function selectArea(name) {
      await button(name).click();
      await panel.getByRole("button", { name, exact: true, pressed: true }).waitFor();
    }
    const tile = text => panel.locator(".qa-tile").filter({ hasText: text });
    const target = async text => new URL(await tile(text).locator("a").getAttribute("href"), base).searchParams;
    async function report(text) {
      const request = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await button("Сформировать отчёт").click();
      if (text) await page.locator(".qa-pick-list button").filter({ hasText: text }).click();
      const data = (await request).postDataJSON();
      const second = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.getByRole("button", { name: "Повторить просмотр" }).click();
      assert.deepEqual((await second).postDataJSON(), data);
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({ state: "hidden" });
      return data;
    }
    await page.goto(base);
    await panel.getByText("Неполные данные · аудит AD").waitFor();
    await tile("истёкшей лицензией").waitFor();
    await button("Повторить загрузку").click();
    await selectArea("Домен");
    await tile("Критические").waitFor();
    assert.equal(await panel.locator(".qa-tile").count(), 2);
    assert.equal((await target("Критические")).get("run"), "example-run");
    assert.equal((await target("Критические")).get("severity"), "high");
    assert.equal((await target("после отметки")).get("reopened"), "1");
    const audit = await report("Критические");
    assert.equal(audit.kind, "quick_adaudit");
    assert.equal(audit.params.run, "example-run");
    assert.equal(audit.params.severity, "high_or_critical");
    assert.equal(audit.params.decision, "unresolved");
    assert.equal(audit.params.include_inactive, false);
    await selectArea("Учёт");
    assert.equal((await target("владельца")).get("ksc_source_id"), "first");
    assert.equal((await target("Неполные карточки")).get("quality"), "incomplete");
    const asset = await report("Неполные карточки");
    assert.equal(asset.kind, "quick_inv");
    assert.equal(asset.params.quality, "incomplete");
    assert.equal(asset.params.ksc_source_id, "first");
    await page.locator(".qa-src").filter({ hasText: "Все источники" }).click();
    await tile("Неполные карточки").getByText("8", { exact: true }).waitFor();
    assert.equal((await target("владельца")).has("ksc_source_id"), false);
    assert.equal(sourceCalls.at(-1), null);
    await selectArea("Защита");
    const license = await report();
    assert.equal(license.params.metric, "license_expired");
    assert.equal(license.params.days, 14);
    assert.deepEqual(license.source_ids, ["first", "second"]);
    assert.equal(attempts, 2);
    security = false;
    await page.setViewportSize({ width: 360, height: 740 });
    await page.goto(base + "/?attention=audit");
    await tile("Неполные карточки").waitFor();
    assert.equal(await button("Сформировать отчёт").count(), 0);
    assert.equal(await button("Домен").count(), 0);
    assert.equal(attempts, 2);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
