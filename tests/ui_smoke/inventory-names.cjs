const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(12000);
      const errors = [], calls = [], saves = [];
      let settings = { forms: {}, name_rules: [] }, applied = false;
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const req = route.request(), path = new URL(req.url()).pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = {
          user: { id: "example", role: "admin", is_admin: true, display_name: "Администратор" },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
        };
        if (path.endsWith("/inv/meta")) json = {
          refs: [{ id: 5, kind: "type", name: "Рабочая станция региона", active: true, data: { cls: "workstation" } },
            { id: 6, kind: "type", name: "Монитор", active: true, data: { cls: "monitor" } }],
          zones: [], perms: ["view", "edit"], props: [], roles: {}, doc_short: {}, settings: { warranty_days: 30 }, cls: {}, st: {},
        };
        if (path.endsWith("/admin/settings/inventory")) {
          if (req.method() === "PUT") { saves.push(req.postDataJSON()); settings = { ...settings, ...req.postDataJSON() }; }
          json = settings;
        }
        if (path.endsWith("/inv/name-rules")) {
          const body = req.postDataJSON();
          calls.push(body);
          if (body.dry_run === false) { applied = true; json = { changed: 1, error_count: 0, errors: [] }; }
          else {
            const rules = body.rules, total = rules.length && !applied ? 1 : 0;
            json = { checked: 3, ksc_checked: 5, ksc_kinds: { server: { rule: 1, os: 3 }, workstation: { rule: 4, os: 2 }, other: { rule: 0, os: 0 } }, unmatched: rules.length ? 0 : 3, busy: 0, total, types: total, locations: 0,
              items: total ? [{ id: 1, inv_no: "ИТ-100001", name: "ws-001", mask: rules[0].mask, type_old: "Рабочая станция", type_new: "Рабочая станция региона", location_new: "" }] : [],
              rules: rules.map(r => ({ mask: r.mask, matched: 3, ksc: 4, problem: "" })), prefixes: rules.length ? [] : [{ prefix: "WS-", n: 3 }] };
          }
        }
        await route.fulfill({ json });
      });
      const button = name => page.getByRole("button", { name, exact: true });
      await page.goto(base + "/inventory/settings?tab=names");
      const help = button("Как настроить правила имён");
      await help.click();
      await page.getByText("после WS- только цифры: WS-001, WS-02").waitFor();
      await page.keyboard.press("Escape");
      await page.getByText("после WS- только цифры: WS-001, WS-02").waitFor({ state: "hidden" });

      await page.getByTitle("Добавить правило WS-").click();
      assert.equal(await page.getByLabel("Имя компьютера").inputValue(), "WS-");
      await page.getByLabel("Имя компьютера").fill("WS-#");
      const type = page.locator(".inv-names select");
      assert.equal(await type.getByRole("option", { name: "Монитор" }).count(), 0);
      await type.selectOption({ label: "Рабочая станция региона" });
      await button("Проверить").click();
      await page.getByRole("link", { name: "ws-001" }).waitFor();
      await page.getByText(/серверы — 1 \(по ОС 3\)/).waitFor();
      const rule = { mask: "WS-#", type_id: 5, location_id: null };
      assert.deepEqual(calls.at(-1), { rules: [rule] });
      assert.equal(await page.getByRole("button", { name: /^Применить/ }).count(), 0);   // несохранённые правила применить нельзя
      await button("Сохранить правила").click();
      await button("Применить (1)").click();
      assert.deepEqual(saves[0].name_rules, [rule]);
      assert.ok(!calls.some(c => c.dry_run === false));
      await page.getByRole("dialog").getByRole("button", { name: "Применить", exact: true }).click();
      await page.getByText(/Изменено: 1 карточка/).waitFor();
      assert.deepEqual(calls.filter(c => c.dry_run === false), [{ dry_run: false }]);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      assert.deepEqual(errors, []);
      await page.close();
      console.log("Правила имён компьютеров", width, "OK");
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
