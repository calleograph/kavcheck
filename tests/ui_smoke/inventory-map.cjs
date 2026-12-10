const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 850 } });
      page.setDefaultTimeout(10000);
      await page.route("**/api/v1/**", async route => {
        const path = new URL(route.request().url()).pathname;
        let body = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) body = {
          user: { id: "example", role: "admin", display_name: "Администратор", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) body = { refs: [], zones: [], perms: [], cfg: {} };
        if (path.endsWith("/inv/geography")) body = {
          total: 1, items: [{ id: 1, name: "example-pc", inv_no: "ИТ-000001", status: "unknown" }],
          groups: [{ country: "Россия", region: "Москва", city: "Москва", status: "unknown", point_basis: "account",
            n: 1, fresh_n: 0, lat: 55.75, lon: 37.62 }], sources: [],
        };
        await route.fulfill({ json: body });
      });
      await page.goto((process.env.KC_URL ?? "http://127.0.0.1:44920") + "/inventory/geography");
      await page.getByRole("button", { name: /Все фильтры/ }).click();
      await page.getByLabel("Состояние наблюдения", { exact: true }).selectOption("unknown");
      const list = page.waitForRequest(req => new URL(req.url()).searchParams.has("city"));
      await page.getByRole("button", { name: "Россия / Москва · 1", exact: true }).click();
      const query = new URL((await list).url()).searchParams;
      assert.equal(query.get("city"), "Москва");
      assert.equal(query.get("status"), "unknown");
      const preview = page.waitForRequest(req => req.url().endsWith("/quick/preview"));
      await page.getByRole("button", { name: "Сформировать отчёт", exact: true }).click();
      const filters = (await preview).postDataJSON().params.geography;
      assert.equal(filters.city, "Москва");
      assert.equal(filters.status, "unknown");
      await page.close();
    }
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
