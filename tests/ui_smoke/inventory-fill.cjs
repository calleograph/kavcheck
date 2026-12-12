const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const base = (process.env.KC_URL ?? "http://127.0.0.1:44920") + "/inventory/assets";
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(12000);
      const errors = [], changes = [], plans = [];
      let releaseFirst;
      const firstSearch = new Promise(resolve => { releaseFirst = resolve; });
      let perms = ["view", "edit", "location", "people"];
      const token = "1".repeat(64);
      const rows = [1, 2, 3].map(id => ({
        id, inv_no: "ИТ-10000" + id, label: "Компьютер " + id, cls: id === 1 ? "vm" : "workstation",
        version: 3, serial: "", user: "", owner: "", tags: [], props_text: {}, location_id: 1, cost: null,
        status: "В эксплуатации", st_cls: "use", ksc_host_id: id, ksc_link: "confirmed",
      }));
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const req = route.request(), path = new URL(req.url()).pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: "example", role: "analyst", display_name: "Специалист" },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = {
          refs: [], zones: [], perms, props: [], roles: { user: "Пользователь", resp: "Ответственный" }, doc_short: {}, settings: { warranty_days: 30 },
          cls: { workstation: "Рабочая станция", vm: "Виртуальная машина" }, st: { use: "В эксплуатации" },
        };
        if (path.endsWith("/inv/assets")) json = { items: rows, total: rows.length };
        if (path.endsWith("/inv/assets/groups")) json = { items: [{ id: 8, name: "Специалист", n: 3 }] };
        if (path.endsWith("/inv/people")) {
          const first = !new URL(req.url()).searchParams.get("q");
          if (first) await firstSearch;
          json = { items: [{ id: first ? 9 : 8, name: first ? "Первый ответ" : "Специалист", active: true }], bi: [] };
        }
        if (path.endsWith("/inv/assets/2") && req.method() === "PUT") {
          changes.push(req.postDataJSON());
          json = { ...rows[1], version: 4, serial: "INV-002" };
        }
        if (path.endsWith("/inv/assets/bulk")) {
          const body = req.postDataJSON();
          plans.push(body);
          json = { found: 2, would_change: body.owner_candidates ? 0 : 2, changed: 2, missing: 0,
            preview_token: token, fields: [], errors: [], error_count: 0 };
        }
        if (path.endsWith("/quick/preview")) json = { items: [], columns: [], total: 0, doc: null };
        await route.fulfill({ json });
      });
      const button = name => page.getByRole("button", { name, exact: true });
      const dialog = page.getByRole("dialog");
      const fill = page.getByRole("group", { name: "Заполнение карточек" });
      const incomplete = "?st=active&quality=incomplete&sort=name&desc=1";
      const withoutOwner = "?st=use&no_owner=1";
      await page.goto(base + incomplete);
      await button("Заполнить ИТ-100001 · ответственный").waitFor();
      const first = page.getByLabel("Выбрать ИТ-100001");
      await first.check();
      await button("Заполнить ИТ-100002 · ответственный, серийный номер").click();
      assert.equal(await dialog.getByLabel("Стоимость, ₽").count(), 0);
      await dialog.getByLabel("Серийный номер").fill("INV-002");
      await button("Сохранить").click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(changes[0].version, 3);
      assert.deepEqual(changes[0].data, { serial: "INV-002" });
      assert.equal(new URL(page.url()).search, incomplete);

      assert.ok(await first.isChecked());
      await button("Вся выборка (3)").click();
      await first.uncheck();
      await fill.getByRole("button", { name: "Ответственный" }).click();
      assert.ok(await button("Проверить").isDisabled());
      const initial = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/inv/people"));
      await dialog.getByRole("button", { name: "не указан" }).click();
      const request = await initial;
      await dialog.getByLabel("Поиск сотрудника").fill("Специалист");
      await dialog.getByRole("option", { name: "Специалист" }).waitFor();
      releaseFirst();
      await (await request.response()).finished();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.equal(await dialog.getByRole("option", { name: "Первый ответ" }).count(), 0);
      await dialog.getByRole("option", { name: "Специалист" }).click();
      await button("Проверить").click();
      await button("Применить к 2").waitFor();
      assert.equal(plans[0].only_empty, true);
      assert.equal(plans[0].dry_run, true);
      assert.deepEqual(plans[0].data, { resp_id: 8 });
      assert.deepEqual(plans[0].filters, { st: "active", quality: "incomplete", props: {} });
      assert.deepEqual(plans[0].exclude_ids, [1]);
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await dialog.getByRole("button", { name: "Сформировать отчёт" }).click();
      const { params } = (await preview).postDataJSON();
      assert.deepEqual(params.exclude_ids, [1]);
      assert.equal(params.quality, "incomplete");
      assert.equal(params.asset_sort, "name");
      assert.equal(params.asset_desc, true);
      await page.keyboard.press("Escape");
      await page.getByRole("dialog", { name: "Заполнить пустые поля" }).getByRole("button", { name: "Применить к 2" }).click();
      await dialog.waitFor({ state: "hidden" });
      assert.deepEqual(plans[1], { ...plans[0], dry_run: false, preview_token: token });

      await page.goto(base + withoutOwner);
      await button("Подтвердить владельцев по всей выборке").click();
      await button("Проверить").click();
      await dialog.getByText(/Пропущено карточек без/).waitFor();
      assert.ok(await button("Применить").isDisabled());
      assert.equal(plans[2].filters.no_owner, "1");
      assert.equal(plans[2].owner_candidates, true);
      assert.equal(plans[2].dry_run, true);
      const confirmation = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await dialog.getByRole("button", { name: "Сформировать отчёт" }).click();
      const selection = (await confirmation).postDataJSON().params;
      assert.equal(selection.owner_confirmation, true);
      assert.equal(selection.st, "use");
      assert.equal(selection.no_owner, "1");
      await page.keyboard.press("Escape");
      await page.getByRole("dialog", { name: "Подтвердить владельцев" }).waitFor();
      await button("Отмена").click();
      await dialog.waitFor({ state: "hidden" });

      await page.goto(base + "?role=user&person=7&group=resp");
      await page.locator(".inv-groups button").filter({ hasText: "Специалист" }).click();
      await page.waitForURL(/exact_resp=8/);
      const grouped = new URL(page.url()).searchParams;
      assert.equal(grouped.get("person"), "7");
      assert.equal(grouped.get("role"), "user");
      perms = ["view"];
      await page.goto(base + incomplete);
      await fill.getByText(/только просмотр/).waitFor();
      assert.equal(await fill.getByRole("button").count(), 0);
      assert.equal(await page.getByRole("button", { name: /^Заполнить ИТ/ }).count(), 0);
      await page.goto(base + withoutOwner);
      await page.getByText(/Назначение владельцев доступно/).waitFor();
      assert.equal(await button("Подтвердить владельцев по всей выборке").count(), 0);
      assert.equal(await button("Найти в AD").count(), 0);
      assert.ok(await button("Сформировать отчёт").isEnabled());
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      assert.deepEqual(errors, []);
      await page.close();
      console.log("Пропуски, владельцы, права и отчёт", width, "OK");
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
