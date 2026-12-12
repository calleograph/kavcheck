const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 850 } });
    page.setDefaultTimeout(9000);
    const offsets = [], errors = [];
    page.on("pageerror", e => errors.push(e.message));
    await page.route("**/api/v1/**", async route => {
      const url = new URL(route.request().url());
      let json = { items: [], total: 0 };
      if (url.pathname.endsWith("/auth/me")) json = {
        user: { id: "example", role: "admin", display_name: "Тест", is_admin: true, is_security: true },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
      };
      if (url.pathname.endsWith("/auth/sources")) json = {
        current: "demo", items: [{ id: "demo", name: "Пример", is_active: true, features: {} }],
      };
      if (url.pathname.endsWith("/events/summary")) {
        const totals = { detections: 101, notcured: 0, attacks: 0, resolved: 0 };
        json = { totals, hosts: { ...totals, detections: 1 }, trend: [{ at: "2026-01-01", ...totals }], top_hosts: [], top_threats: [] };
      }
      if (url.pathname.endsWith("/events")) {
        const offset = Number(url.searchParams.get("offset"));
        offsets.push(offset);
        // Вторая страница пересекается с первой на одно событие того же компьютера.
        const ids = offset === 0 ? Array.from({ length: 100 }, (_, i) => i + 1) : [100, 101];
        json = { items: ids.map(id => ({ event_id: id, host_id: 1, host_known: true, host: "example",
          at: "2026-01-01", type: "detected", type_title: "Событие", threat: "Пример " + id })), total: 102 };
      }
      await route.fulfill({ json });
    });
    await page.goto((process.env.KC_URL ?? "http://127.0.0.1:44920") + "/events");
    await page.getByText("Показано 100 из 102").first().waitFor();
    await page.evaluate(() => window.scrollTo({ top: document.body.scrollHeight, behavior: "instant" }));
    await page.getByRole("button", { name: "Пример 101", exact: true }).waitFor();
    await page.getByText("Список изменился. Показано 101 из 102").waitFor();
    assert.deepEqual(offsets, [0, 100]);
    const refresh = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/events"));
    await page.getByRole("button", { name: "Обновить", exact: true }).first().click();
    await refresh;
    assert.equal(offsets.at(-1), 0);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
