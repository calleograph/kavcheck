// «Проверить уязвимости»: «+», вставка списка, подсети, зоны, компьютеры и набор, который переживает новый поиск.
const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const sid = "11111111-1111-4111-8111-111111111111";
const zone = "22222222-2222-4222-8222-222222222222";
const row = key => ({ key, title: "Учебная запись " + key, description: "", severity: "high", severity_ru: "Высокая", score: 8, score_version: "3.1", score_source: "nvd", exploited: false, has_fix: true, published: "2026-01-01", modified: "2026-01-01", ids: [key], sources: ["nvd"], products: ["Example"], finding: null });
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 900 }, reducedMotion: "reduce" });
      const errors = [], previews = [];
      page.on("pageerror", e => errors.push(e.message));
      page.setDefaultTimeout(12000);
      await page.route("**/api/v1/**", async route => {
        const { pathname } = new URL(route.request().url());
        let json = { items: [], total: 0 };
        if (pathname.endsWith("/auth/me")) json = { user: { id: "example", display_name: "Тест", role: "analyst", local: true }, csrf_token: "test", site_name: "KAV Checker", activity_days: 30, default_theme: "night", current_source_id: sid };
        if (pathname.endsWith("/auth/sources")) json = { items: [{ id: sid, name: "Учебный источник", host: "ksc.example.local", is_active: true, features: {}, last_check_ok: true, database: "KAV" }], current: sid };
        if (pathname.endsWith("/eol/summary")) json = { base: { include_in_analytics: false }, findings: { eol: 0, extended: 0, upcoming: 0 } };
        if (pathname.endsWith("/vdb/vulns")) json = { items: [row("CVE-2099-0001"), row("CVE-2099-0002")], total: 2 };
        if (pathname.endsWith("/zones/options/list")) json = { items: [{ id: "none", name: "Без ответственного" }, { id: zone, name: "Учебная зона" }] };
        if (pathname.endsWith("/hosts")) json = { items: [{ host_id: 7, name: "pc-example-07", ip: "192.0.2.7", group: "Учебная группа" }], total: 1 };
        if (pathname.endsWith("/quick/preview")) {
          const body = route.request().postDataJSON();
          previews.push(body);
          json = { total: 0, items: [], columns: [], doc: { title: "", subtitle: "", severity: null, tables: [], metrics: [], conditions: [], notes: [],
            checked: body.params.vuln_keys.map((id, i) => ({ id, hosts: i ? 0 : 3, known: i < 3, status_ru: "", severity_ru: "Высокая", title: "Учебная запись", kev: "", by_ksc: i ? 0 : 2, by_ext: i ? 0 : 1, by_win: 0, note: "" })), area: (body.params.nets ?? []).map(area => ({ kind: "Подсеть", area, hosts: 3, vulns: 1 })) } };
        }
        await route.fulfill({ json });
      });
      await page.goto(base + "/vdb");
      const open = page.getByRole("button", { name: /^Проверить уязвимости/ });
      await open.waitFor();
      if (width > 1000) {
        await page.getByRole("button", { name: "Добавить в список для отчёта: CVE-2099-0002" }).click();
        await page.getByLabel("Поиск уязвимости").fill("example");                       // новый поиск набор не сбрасывает
        await page.getByRole("button", { name: "Убрать из списка для отчёта: CVE-2099-0002" }).waitFor();
      }
      await open.click();
      const dialog = page.getByRole("dialog", { name: "Проверить уязвимости" });
      const input = dialog.getByLabel("Добавить уязвимость");
      if (width < 1000) assert.equal(previews.length, 0, "Пустой список не проверяется");
      await input.fill("CVE-2099-0001");
      await dialog.getByRole("button", { name: "Добавить", exact: true }).click();
      await input.fill("Письмо: cve-2099-0003, БДУ:2099-00004 и ещё раз CVE-2099-0001");
      await input.press("Enter");
      await input.fill("не идентификатор");
      await input.press("Enter");
      await dialog.getByText("Не распознан идентификатор", { exact: false }).waitFor();
      await input.fill("");
      await dialog.getByLabel("Подсети и адреса").fill("192.0.2.0/24,");
      await dialog.getByLabel("Добавить зону ответственности").selectOption(zone);
      await dialog.getByRole("combobox", { name: "Найти компьютер" }).fill("pc-ex");
      await dialog.getByRole("option", { name: /pc-example-07/ }).waitFor();
      await page.keyboard.press("Enter");
      await dialog.getByRole("button", { name: "Убрать pc-example-07" }).waitFor();
      await dialog.getByText("3 компьютера, уязвимостей 1").waitFor();
      await dialog.getByText("Чем найдено: Kaspersky — 2, внешние базы — 1").waitFor();
      while (!previews.at(-1).params.host_ids?.length) await page.waitForTimeout(50);
      const { params, source_ids } = previews.at(-1);
      const keys = ["CVE-2099-0001", "CVE-2099-0003", "BDU:2099-00004"];
      assert.deepEqual(params.vuln_keys, width > 1000 ? ["CVE-2099-0002", ...keys] : keys);
      assert.deepEqual([params.nets, params.zones, params.host_ids, source_ids], [["192.0.2.0/24"], [zone], [7], [sid]]);
      await dialog.getByRole("button", { name: "Убрать CVE-2099-0003" }).click();
      await dialog.getByText("Затронутых компьютеров в выбранной области не найдено", { exact: false }).waitFor();
      assert(await dialog.getByRole("button", { name: "Excel (XLSX)" }).isEnabled(), "Отчёт «проверено, не найдено» можно выгрузить");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.keyboard.press("Escape");
      await page.goto(base + "/vulnerabilities");                                            // та же проверка со страницы Kaspersky: номера вставлены в поиск без «CVE-»
      await page.getByLabel("Поиск уязвимости").fill("2099-14274 , 2099-142748");
      await page.getByRole("button", { name: "Проверить все вместе" }).click();
      await dialog.getByText("CVE-2099-142748").waitFor();
      while (!previews.at(-1).params.vuln_keys.includes("CVE-2099-142748")) await page.waitForTimeout(50);
      assert.deepEqual(previews.at(-1).params.vuln_keys, ["CVE-2099-14274", "CVE-2099-142748"]);
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
