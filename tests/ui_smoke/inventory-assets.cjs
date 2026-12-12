const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(10000);
      const errors = [], views = [];
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const req = route.request(), url = new URL(req.url()), path = url.pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: "example", role: "admin", display_name: "Администратор", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = {
          refs: [], zones: [], perms: ["create", "edit", "people", "docs"], props: [],
          cls: { workstation: "Рабочая станция", laptop: "Ноутбук", server: "Сервер", vm: "Виртуальная машина" },
          st: { use: "В эксплуатации", stock: "На складе" }, settings: { warranty_days: 30 }, roles: { owner: "Владелец" }, doc_short: {},
        };
        if (path.endsWith("/quick/preview")) json = { items: [], columns: [], total: 0, doc: null };
        if (path.endsWith("/inv/views")) {
          if (req.method() === "POST") { views.push({ ...req.postDataJSON(), id: 1, mine: true }); json = { id: 1 }; }
          else json = { items: views };
        }
        if (path.endsWith("/inv/views/1") && req.method() === "DELETE") { views.pop(); json = { ok: true }; }
        if (path.endsWith("/inv/assets")) {
          const offset = Number(url.searchParams.get("offset"));
          const items = Array.from({ length: Math.min(100, 147 - offset) }, (_, i) => ({
            id: offset + i + 1, inv_no: "ИТ-" + (100001 + offset + i), label: "Компьютер " + (offset + i + 1),
            serial: "XYZ100", type: "Рабочая станция", name: "Компьютер " + (offset + i + 1),
            hostname: "example-" + (offset + i + 1), cls: "workstation", ksc_host_id: 1, ksc_link: "confirmed",
            status: "В эксплуатации", st_cls: "use", cost_text: "10 000,00", warranty_until: "2030-01-01",
            location: "Филиал / Первый этаж / Кабинет 5", resp: "Специалист", account_city: "Москва",
            user: "Сотрудник", owner: "Владелец " + (offset + i + 1), tags: [], props_text: {},
          }));
          json = { total: 147, items };
        }
        await route.fulfill({ json });
      });
      const base = (process.env.KC_URL ?? "http://127.0.0.1:44920") + "/inventory/assets";
      await page.goto(base + "?st=active&cls=workstation,laptop,server,vm&ksc=linked");
      await page.getByText("ИТ-100001").waitFor();
      assert.equal(await page.getByRole("combobox", {name: "Класс"}).inputValue(), "workstation,laptop,server,vm");
      const button = name => page.getByRole("button", {name, exact: true});
      const view = page.getByLabel("Вид реестра");
      const quality = page.getByRole("combobox", {name: "Качество карточки"});
      const first = page.getByLabel("Выбрать ИТ-100001");
      await button("Развернуть подробности: ИТ-100001").click();
      await page.getByText("Владелец 1", {exact:true}).waitFor();
      const request = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.locator(".xrow").getByRole("button", {name: "Сформировать отчёт"}).click();
      assert.deepEqual((await request).postDataJSON().params.ids, [1]);
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({state: "hidden"});
      await first.check();
      await button("Вся выборка (147)").click();
      await first.uncheck();
      await page.getByText(/исключено 1/).waitFor();
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.locator(".dock").getByRole("button", { name: "Сформировать отчёт"}).click();
      await page.getByRole("button", { name: /Реестр ИТ-оборудования/}).click();
      const selected = (await preview).postDataJSON().params;
      assert.deepEqual(selected.exclude_ids, [1]);
      assert.equal(selected.ksc, "linked");
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({state: "hidden"});
      const serial = page.getByRole("columnheader", { name: "Серийный номер"});
      await quality.selectOption("duplicate_serial");
      await page.locator('th[aria-sort="ascending"]').filter({hasText:"Серийный номер"}).waitFor();
      assert.equal(await page.locator(".dock").count(), 0);
      await serial.click();
      await page.locator('th[aria-sort="descending"]').filter({hasText:"Серийный номер"}).waitFor();
      await page.getByRole("combobox", {name: "Группировка"}).selectOption("owner");
      await page.waitForURL(/group=owner/);
      await page.locator(".inv-groups").waitFor();
      await button("Настроить вид").click();
      await page.getByRole("checkbox", { name: "Гарантия", exact: true}).click();
      await page.getByRole("columnheader", { name: "Гарантия"}).waitFor({state: "detached"});
      await page.getByLabel("Название вида").fill("Дубли оборудования");
      await button("Сохранить вид").click();
      await page.waitForFunction(() => document.querySelector('[aria-label="Вид реестра"]').value === "1");
      assert.equal(views[0].shared, false);
      assert.equal(views[0].params.hide, "warranty");
      assert.equal(views[0].params.group, "owner");
      await view.selectOption("all");
      await page.getByRole("columnheader", { name: "Гарантия"}).waitFor();
      await view.selectOption("1");
      await page.locator('th[aria-sort="descending"]').filter({hasText:"Серийный номер"}).waitFor();
      assert.equal(await quality.inputValue(), "duplicate_serial");
      assert.equal(await page.getByRole("combobox", {name: "Группировка"}).inputValue(), "owner");
      assert.equal(await page.getByRole("columnheader", { name: "Гарантия"}).count(), 0);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
      await button("Настроить вид").click();
      await button("Удалить вид").click();
      await button("Удалить").click();
      await page.getByRole("dialog").waitFor({ state: "hidden" });
      assert.equal(views.length, 0);
      assert.equal(await quality.inputValue(), "duplicate_serial");
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
