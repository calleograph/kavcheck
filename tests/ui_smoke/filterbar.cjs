const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 360]) {
      const page = await browser.newPage({ viewport: { width, height: 800 } });
      page.setDefaultTimeout(10000);
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const path = new URL(route.request().url()).pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: "example", role: "admin", display_name: "Администратор", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = {
          refs: [], zones: [], perms: [], props: [], roles: {}, doc_short: {}, settings: { warranty_days: 30 },
          cls: { server: "Сервер" }, st: { use: "В эксплуатации" },
        };
        if (path.endsWith("/inv/assets")) json = {
          items: [{ id: 1, inv_no: "ИТ-100001", label: "Пример", cls: "server", tags: [], props_text: {} }], total: 1,
        };
        if (path.endsWith("/quick/preview")) json = { items: [], columns: [], total: 0, doc: null };
        await route.fulfill({ json });
      });
      await page.goto(base + "/inventory/assets?cls=server&ksc=linked");
      const bar = page.getByRole("search", { name: "Фильтрация списка" });
      const search = bar.getByRole("textbox", { name: "Поиск оборудования" });
      const button = name => bar.getByRole("button", { name });
      const toggle = button(/^Все фильтры/);
      const focused = el => el.evaluate(node => document.activeElement === node);
      const fits = () => bar.evaluate(el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth);

      await search.fill("example".repeat(16));
      await button(/^Убрать фильтр: Поиск/).waitFor();
      assert.ok(await fits(), "Длинное значение выходит за ширину панели");
      await search.press("Escape");
      await button(/^Убрать фильтр: Поиск/).waitFor({ state: "hidden" });
      assert.equal(await search.inputValue(), "");
      await search.fill("example");
      await button(/^Убрать фильтр: Поиск: example$/).waitFor();
      await button("Очистить поиск").click();
      assert.ok(await focused(search));
      assert.equal(await search.inputValue(), "");
      await button(/^Убрать фильтр: Поиск/).waitFor({ state: "hidden" });

      await toggle.press("Enter");
      const group = bar.getByRole("group", { name: "Все фильтры", exact: true });
      await group.locator(":focus").waitFor();
      assert.equal(await toggle.getAttribute("aria-controls"), await group.getAttribute("id"));
      assert.ok(await fits());
      assert.ok((await bar.getByRole("list").boundingBox()).y < (await group.boundingBox()).y);
      await page.keyboard.press("Escape");
      assert.equal(await toggle.getAttribute("aria-expanded"), "false");
      assert.ok(await focused(toggle));
      await button(/^Убрать фильтр: Класс/).press("Enter");
      await button(/^Убрать фильтр: Класс/).waitFor({ state: "hidden" });
      assert.ok(await focused(button(/^Убрать фильтр: Связаны/)));

      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await button("Сформировать отчёт").click();
      await page.getByRole("button", { name: /Реестр ИТ-оборудования/ }).click();
      const { params } = (await preview).postDataJSON();
      assert.equal(params.ksc, "linked");
      assert.ok(!params.cls && !params.q, JSON.stringify(params));
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({ state: "hidden" });
      await button("Сбросить").click();
      await bar.getByRole("list").waitFor({ state: "hidden" });
      assert.deepEqual(errors, []);
      await page.close();
      console.log("Панель фильтров, ширина", width, "OK");
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
