const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    page.setDefaultTimeout(7500);
    const errors = [], queries = [];
    let role = "admin";
    page.on("pageerror", e => errors.push(e.message));
    const base = (process.env.KC_URL ?? "http://127.0.0.1:44920") + "/protection";
    const av = { product: "Пример", code: "demo", build: "3.2", has_rtp: true };
    const source = "00000000-0000-4000-8000-000000000001";
    const hosts = [
      { host_id: 1, name: "ПК-1", av, problems: ["rtp_off"], online: true },
      { host_id: 2, name: "ПК-2", av: null, problems: ["no_av"], online: true },
      { host_id: 3, name: "ПК-3", av, problems: [], online: false, state_unknown: true },
    ].map(h => ({ ...h, group: "Офис", ip: "192.0.2." + h.host_id, status_reasons: [] }));
    await page.addInitScript(() => localStorage.setItem("kc:scope-all", "1"));
    await page.route("**/api/v1/**", async route => {
      const req = route.request(), url = new URL(req.url()), path = url.pathname;
      let json = { items: [], total: 0 };
      if (path.endsWith("/auth/me")) json = {
        user: { id: "example", role, display_name: "Тест", is_admin: role === "admin", is_security: role === "admin" },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
      };
      if (path.endsWith("/auth/sources")) json = { current: source,
        items: [source, "00000000-0000-4000-8000-000000000002"].map((id, i) => ({ id, name: "Тест " + i, is_active: true, features: {} })) };
      if (path.endsWith("/zones/options/list")) json = { items: [{ id: "demo", name: "Офис" }, { id: "none", name: "Без зоны" }] };
      if (path.endsWith("/protection")) {
        const f = Object.fromEntries(url.searchParams), online = f.online === "true";
        queries.push({ ...f, source: req.headers()["x-source-id"] });
        const scope = hosts.filter(h => !online || h.online);
        const items = scope.filter(h => (!f.problem || (f.problem === "unknown" && h.state_unknown) || h.problems.includes(f.problem)) && (!f.build || h.av?.build === f.build)
          && (!f.q || h.name.includes(f.q)) && (!f.status_reason || !h.av));
        json = { items, total: items.length, summary: {
          kinds: { server: 1, workstation: 2, mobile: 1, other: 0 }, hosts: scope.length, state_unknown: scope.filter(h => h.state_unknown).length, online_data: true, online_only: online, offline_hosts: hosts.length - scope.length,
          hidden_hosts: 0, activity_days: 30, protected: 0, bases_days: 3, scan_days: 30, hw: { linux: 0 }, ok: 0,
          problems: [{ key: "no_av", title: "Нет антивируса", hosts: 1 }, { key: "rtp_off", title: "Защита не работает", hosts: 1 }],
          ksc_status: {}, reasons: [{ bit: 32, title: "Нет антивируса", hosts: 1 }],
          versions: [{ code: av.code, product: av.product, latest: av.build, hosts: 2, on_latest: 2, versions: [{ build: av.build, hosts: 2 }] }],
        } };
      }
      if (path.endsWith("/quick/preview")) json = { items: [], total: 1 };
      if (path.endsWith("/reports") && req.method() === "POST") json = { id: "demo", status: "done" };
      await route.fulfill({ json });
    });
    const button = name => page.getByRole("button", { name, exact: true });
    const shown = name => page.getByRole("link", { name, exact: true }).waitFor();
    const withRequest = async (endpoint, action) => {
      const [request] = await Promise.all([
        page.waitForRequest(req => req.method() === "POST" && req.url().endsWith(endpoint)), action(),
      ]);
      return request.postDataJSON();
    };
    const close = async () => { await page.keyboard.press("Escape"); await page.getByRole("dialog").waitFor({ state: "hidden" }); };
    await page.goto(base + "?zone=demo&problem=hw&hw_level=critical&online=0");
    await page.getByText("Ресурсы: критические").waitFor();
    await page.locator(".meters").getByRole("button", { name: /Защита не работает/ }).click();
    await shown("ПК-1");
    assert.equal(queries.at(-1).source, source);
    assert(!queries.at(-1).hw_level);
    assert.equal(queries.at(-1).zone, "demo");
    assert.equal(await page.getByRole("radio", { name: /Тип не определён/ }).count(), 0);
    assert.equal(await page.getByRole("radio", { name: "Мобильные 1" }).count(), 1);           // планшеты — отдельным типом, если есть
    assert.equal(await page.getByRole("radio", { name: "Все 4" }).count(), 1);
    await Promise.all([
      page.waitForResponse(r => new URL(r.url()).searchParams.get("device_kind") === "server"),
      page.getByRole("radio", { name: /Серверы/ }).click(),
    ]);
    await shown("ПК-1");
    await button("Версии продуктов").click();
    await Promise.all([
      page.waitForResponse(r => new URL(r.url()).searchParams.get("build") === av.build),
      button("3.2 · 2").click(),
    ]);
    await shown("ПК-1");
    await page.getByRole("columnheader", { name: "Компьютер", exact: true }).press("Enter");
    await shown("ПК-1");
    await page.getByRole("search").getByRole("button", { name: /Все фильтры/ }).click();
    await page.getByLabel("Группа администрирования").fill("Офис");
    const reportButton = page.locator(".fbar .report-btn");
    assert(await reportButton.isDisabled());
    const report = await withRequest("/quick/preview", () => reportButton.click());
    assert.deepEqual(report.source_ids, [source]);
    assert.deepEqual(report.params.host_ids, []);
    assert.equal(report.params.group_contains, "Офис");
    assert.equal(report.params.problem, "rtp_off");
    assert.equal(report.params.device_kind, "server");
    assert.equal(report.params.product, av.code);
    assert.equal(report.params.build, av.build);
    assert.equal(report.params.zone, "demo");
    assert.equal(report.params.online_only, false);
    assert.equal(report.params.protection_sort, "name");
    assert.equal(report.params.protection_desc, false);
    const job = await withRequest("/reports", () => button("Excel (XLSX)").click());
    assert.deepEqual(job.source_ids, report.source_ids);
    assert.deepEqual(job.params, report.params);
    await close();
    await button("Развернуть подробности: ПК-1").click();
    const single = await withRequest("/quick/preview", () => button("Отчёт по компьютеру").click());
    assert.deepEqual(single.params.host_ids, [1]);
    await close();
    await button("Сбросить").click();
    await shown("ПК-3");
    await page.getByRole("table").getByText("Состояние защиты неизвестно").waitFor();
    await page.getByRole("button", { name: /Показать компьютеры с неизвестным состоянием защиты/ }).click();
    await page.getByRole("link", { name: "ПК-1" }).waitFor({ state: "hidden" });
    await shown("ПК-3");
    await button("Развернуть подробности: ПК-3").click();
    await page.getByText("Недостаточно данных", { exact: true }).waitFor();
    const unknown = await withRequest("/quick/preview", () => reportButton.click());
    assert.equal(unknown.params.problem, "unknown");
    await close();
    await button("Сбросить").click();
    await shown("ПК-2");
    await button("Причины статуса KSC").click();
    await Promise.all([
      page.waitForResponse(r => new URL(r.url()).searchParams.get("status_reason") === "32"),
      page.getByRole("button", { name: /Показать компьютеры: Нет антивируса/ }).click(),
    ]);
    await page.getByRole("link", { name: "ПК-1" }).waitFor({ state: "hidden" });
    await shown("ПК-2");
    await page.getByRole("checkbox", { name: "Выбрать ПК-2" }).check();
    const selected = await withRequest("/quick/preview", () => page.getByRole("toolbar", { name: "Выбранные компьютеры" }).getByRole("button", { name: "Сформировать отчёт" }).click());
    assert.equal(selected.params.status_reason, "32");
    assert.deepEqual(selected.params.host_ids, [2]);
    await close();
    role = "viewer";
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(base);
    await shown("ПК-1");
    await page.locator(".meters").getByRole("button", { name: /Без антивируса/ }).click();
    await shown("ПК-2");
    assert.equal(await reportButton.count(), 0);
    await page.waitForFunction(() => document.getElementById("prot-hosts") === document.activeElement);
    await page.waitForFunction(() => {
      const row = document.querySelector('.prot-view a[href="/hosts/2"]')?.getBoundingClientRect();
      return row && row.top > 0 && row.bottom < innerHeight;
    });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
