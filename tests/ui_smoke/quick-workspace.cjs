const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1366, height: 768 } });
    page.setDefaultTimeout(10000);
    const errors = [], saved = [];
    let requests = 0, preview, metrics = 0;
    page.on("pageerror", e => errors.push(e.message));
    await page.route("**/api/v1/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json = { items: [], total: 0 };
      if (path.endsWith("/auth/me")) json = {
        user: { id: "example", role: "admin", display_name: "Тест", is_admin: true, is_security: true },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 14, default_theme: "night",
        quick: { items: ["retired", "find-host", "find-software"], reports: [] },
      };
      if (path.endsWith("/auth/sources")) {
        requests++;
        json = { current: "first", items: ["first", "second"].map(id => ({ id, name: id, is_active: true, features: {} })) };
      }
      if (path.endsWith("/auth/source")) return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
      if (path.endsWith("/auth/me/quick")) {
        saved.push(req.postDataJSON());
        if (saved.length === 1) return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
      }
      if (path.endsWith("/overview/attention")) {
        metrics++;
        json = { scope: { ok: 1, sources: 1 }, security: {}, totals: { no_av: 8 } };
      }
      if (path.endsWith("/quick/preview")) {
        preview = req.postDataJSON();
        return route.fulfill({ status: 503, json: { detail: "Повторите позже" } });
      }
      await route.fulfill({ json });
    });
    const button = name => page.getByRole("button", { name, exact: true });
    const ready = () => page.getByText("Компьютеры без антивируса").waitFor();
    await page.goto(process.env.KC_URL ?? "http://127.0.0.1:44920");
    await ready();
    await button("Скрыть боковое меню").click();
    await page.reload();
    await ready();
    assert.equal(await page.locator("#site-nav").isVisible(), false);
    await button("Показать боковое меню").click();
    await page.getByTitle("Перейти к поиску").click();
    await page.locator(".gsearch input:focus").waitFor();
    await page.keyboard.press("Escape");
    const initial = requests;
    await button("Настроить панель").click();
    await button("Сдвинуть «Найти компьютер» вперёд").click();
    await button("Повторить сохранение").click();
    await page.getByText("Сохранено", { exact: true }).waitFor();
    assert.deepEqual(saved[1].items, ["retired", "find-software", "find-host"]);
    await button("Добавить действие").click();
    await page.getByLabel("Фильтр списка").fill("пользователя");
    await page.locator(".qa-pick-list button").first().click();
    await page.keyboard.press("Escape");
    await page.locator(".qa-pick-list").waitFor({ state: "hidden" });
    assert.equal(await button("Добавить действие").evaluate(el => el === document.activeElement), true);
    await button("Готово").click();
    assert.equal(requests, initial);
    const calls = metrics;
    await button("Обновить показатели").click();
    await ready();
    assert.ok(metrics > calls);
    await page.locator(".qa-src").filter({ hasText: "Все источники" }).click();
    await page.locator(".qa-src").filter({ hasText: "second" }).click();
    await page.getByText(/Не удалось переключить источник/).waitFor();
    assert.match(await page.locator(".qa-src[aria-pressed=true]").innerText(), /Все источники/);
    const response = page.waitForResponse(r => r.url().endsWith("/quick/preview"));
    await button("Сводка KSC").click();
    await response;
    assert.deepEqual(preview.source_ids, ["first", "second"]);
    assert.equal(preview.params.days, 14);
    await page.keyboard.press("Escape");
    await page.setViewportSize({ width: 360, height: 720 });
    assert.equal(await page.locator(".nav-width").isVisible(), false);
    assert.equal(await page.locator(".burger").isVisible(), true);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
