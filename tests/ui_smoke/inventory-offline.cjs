const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 850 } });
      page.setDefaultTimeout(7500);
      const sent = [];
      let user = "example", release;
      const wait = new Promise(resolve => { release = resolve; });
      const base = (process.env.KC_URL ?? "http://127.0.0.1:44920") + "/inventory/counts/";
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const path = new URL(route.request().url()).pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: user, role: "admin", display_name: "Тест", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = { refs: [], zones: [], perms: ["count"], cfg: {}, st: {} };
        if (path.endsWith("/counts/1") || path.endsWith("/counts/2")) json = {
          id: Number(path.at(-1)), no: "Т-1", title: "Сверка оборудования", stats: { locations: [] },
          status: path.endsWith("/1") ? "active" : "closed", status_ru: "Проверка", location_id: null,
        };
        if (path.endsWith("/offline")) json = { locations: [], items: [], at: "2026-01-01T10:00:00Z" };
        if (path.endsWith("/scan")) return route.abort("internetdisconnected");
        if (path.endsWith("/sync")) {
          const codes = route.request().postDataJSON().scans.map(s => s.code);
          sent.push(codes);
          const first = sent.length === 1;
          if (first) await wait;
          json = { results: codes.map(code => first && code === "B"
            ? { code, result: "error", error: "Помещение недоступно" } : { code, result: "found" }) };
        }
        await route.fulfill({ json });
      });
      const input = page.getByLabel("Код или номер");
      const scan = async code => { await input.fill(code); await input.press("Enter"); };
      const pending = n => page.getByText("не отправлено: " + n, { exact: true }).waitFor();
      const send = page.getByRole("button", { name: "Отправить сейчас" });
      await page.goto(base + "1");
      await scan("A"); await pending(1);
      await scan("B"); await pending(2);
      const req = page.waitForRequest(r => r.url().endsWith("/sync"));
      await send.click(); await req;
      await scan("C"); await pending(3);
      release();
      await page.getByText(/Помещение недоступно/).first().waitFor();
      await pending(2);
      await page.getByText("Принято", { exact: true }).waitFor();
      await page.getByRole("button", { name: "Завершить", exact: true }).click();
      await page.getByText(/Остались неотправленные отметки/).waitFor();
      assert.equal(await page.getByRole("dialog").count(), 0);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
      assert.deepEqual(sent, [["A", "B"]]);
      user = "other";
      await page.reload();
      await input.waitFor();
      assert.equal(await send.count(), 0);
      user = "example";
      const synced = page.waitForResponse(r => r.url().endsWith("/sync"));
      await page.reload(); await synced;
      await send.waitFor({ state: "hidden" });
      assert.deepEqual(sent, [["A", "B"], ["B", "C"]]);
      await page.goto(base + "2");
      await page.getByText("Нет данных", { exact: true }).waitFor();
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
