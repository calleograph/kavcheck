const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const sid = "00000000-0000-4000-8000-000000000001";
const source = { id: sid, name: "Учебный источник", is_active: true, features: {} };
const finding = {
  source_id: sid, source: source.name, kind: "app", kind_ru: "Программа", subject: "runtime", title: "Example Runtime", version: "2.1",
  status: "eol", severity: "critical", severity_ru: "Критическая", confidence: "high", confidence_ru: "По названию и версии",
  confirmed: true, eol_product: "example-runtime", eol_label: "Example Runtime", eol_release: "2", eol_from: "2025-01-01",
  eoes_from: null, days_left: -100, condition: "Производитель завершил поддержку ветки", hosts_active: 1, hosts: 2,
};
const device = { source_id: sid, source: source.name, host_id: 1, name: "PC-01", ip: "192.0.2.1", os: "Example OS",
  active: true, online: true, group: "Учебная группа", zones: [], last_connected: null };
const product = { name: finding.eol_product, label: finding.title, category: "runtime", releases: 1, supported: 0, installed_hosts: 1 };
const branch = { ...finding, name: "2", label: "Ветка 2", status_ru: "Поддержка закончилась", latest: "2.4", installed_hosts: 1 };

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390, 1440]) {
      const page = await browser.newPage({ viewport: { width, height: 900 }, reducedMotion: "reduce" });
      page.setDefaultTimeout(12000);
      const errors = [];
      page.on("pageerror", error => errors.push(error.message));
      await page.route("**/api/v1/**", async route => {
        const { pathname } = new URL(route.request().url());
        let json = { items: [], total: 0 };
        if (pathname.endsWith("/auth/me")) json = { user: { id: "example", display_name: "Тест", role: "analyst" },
          csrf_token: "test", site_name: "KAV Checker", activity_days: 30, default_theme: "night" };
        if (pathname.endsWith("/auth/sources")) json = { current: sid, items: [source] };
        if (pathname.endsWith("/eol/summary")) json = { base: { products: 1, soon_days: 180 }, findings: { eol: 1, extended: 0, upcoming: 0 },
          devices: { eol: 1, extended: 0, upcoming: 0 }, complete: true, incomplete: [], sources: {} };
        if (pathname.endsWith("/eol/infra")) json = { items: [finding], total: 1, by_status: { eol: 1 }, publishers: [] };
        if (pathname.endsWith("/eol/infra/hosts") || pathname.endsWith("/eol/infra/affected")) json = { items: [device], total: 1 };
        if (pathname.endsWith("/eol/products")) json = { items: [product], total: 1, categories: [] };
        if (pathname.endsWith("/eol/products/example-runtime")) json = { ...product, links: {}, labels: {}, releases: [branch] };
        if (pathname.endsWith("/quick/preview")) json = { items: [], total: 1, columns: [], doc: { tables: [], metrics: [], conditions: [], notes: [] } };
        await route.fulfill({ json });
      });
      const preview = (el) => Promise.all([
        page.waitForRequest(r => r.url().endsWith("/quick/preview")), el.getByRole("button", { name: "Сформировать отчёт" }).click(),
      ]).then(([request]) => request.postDataJSON());
      await page.goto(base + "/eol?zone=example-zone");
      await page.getByRole("button", { name: /^1: Устройства · Поддержка закончилась/ }).click();
      const summaryList = page.getByRole("dialog", { name: "Устройства · Поддержка закончилась" });
      await summaryList.getByRole("link", { name: device.name }).waitFor();
      const searched = page.waitForResponse(r => r.url().includes("/eol/infra/affected") && new URL(r.url()).searchParams.get("q") === "PC-*");
      await summaryList.getByRole("textbox", { name: "Поиск по списку устройств" }).fill("PC-*");
      assert.equal(new URL((await searched).url()).searchParams.get("zone"), "example-zone");
      const summaryReport = await preview(summaryList);
      assert.equal(summaryReport.params.host_bucket, "eol");
      assert.equal(summaryReport.params.host_q, "PC-*");
      assert.equal(summaryReport.params.zone, "example-zone");
      assert.deepEqual(summaryReport.source_ids, [sid]);
      await page.keyboard.press("Escape");
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: /Основание оценки · Example Runtime/ }).click();
      const devices = page.getByRole("dialog", { name: finding.title, exact: true });
      await devices.getByText(finding.condition, { exact: false }).waitFor();
      const report = await preview(devices);
      assert.deepEqual(report.params.finding, { source_id: sid, kind: finding.kind, subject: finding.subject, version: finding.version });
      await page.keyboard.press("Escape");
      await page.keyboard.press("Escape");
      await page.goto(base + "/eol?tab=products&p=example-runtime");
      const card = page.getByRole("dialog", { name: finding.title, exact: true });
      await card.getByRole("columnheader", { name: "Ветка", exact: true }).click();
      const branches = await preview(card);
      assert.equal(branches.params.catalog_view, "releases");
      assert.equal(branches.params.release_sort, "name");
      await page.keyboard.press("Escape");
      await card.getByRole("button", { name: /Устройства с Example Runtime · ветка 2/ }).click();
      const branchDrawer = page.getByRole("dialog", { name: "Example Runtime · 2", exact: true });
      await branchDrawer.getByRole("link", { name: device.name }).waitFor();
      assert.equal((await preview(branchDrawer)).params.release, "2");
      await page.keyboard.press("Escape");
      const capture = process.env.KC_EOL_CAPTURE;
      if (capture) await page.screenshot({ path: `${capture}/eol-${width}.png` });
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
