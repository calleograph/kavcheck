const assert = require("node:assert/strict");
const { chromium } = require("playwright");

const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const sid = "00000000-0000-4000-8000-000000000001";
const other = "00000000-0000-4000-8000-000000000002";
const at = "2026-01-03T08:00:00Z";
const host = { host_id: 7, name: "test-pc", ip: "192.0.2.7", os: "Windows", group: "Пример",
  last_connected: at, critical: 1, high: 0, warning: 0, patchable: 1, products: 1, total: 1 };
const finding = { occurrence_id: 17, kla_id: "KLA10001", severity: "critical", severity_label: "критическая",
  url: "https://example.org/advisory", cve: ["CVE-2026-0001"], product: "Программа A", product_version: "1.2",
  app_name: "Программа A", app_version: "1.2.3", publisher: "Пример", detected: at, patches_available: true, kb: ["KB1234"], mssb: [] };

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(12000);
      const errors = [];
      let expectedSource = sid;
      page.on("pageerror", e => errors.push(e.message));
      await page.route("**/api/v1/**", async route => {
        const url = new URL(route.request().url()), path = url.pathname;
        let json = { items: [], total: 0 };
        if (path.endsWith("/auth/me")) json = { user: { id: "example", role: "admin", display_name: "Пример", is_admin: true, is_security: true },
          csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night" };
        if (path.endsWith("/auth/sources")) json = { current: sid, items: [{ id: sid, name: "Тестовый KSC", is_active: true, features: {} }, { id: other, name: "Второй KSC", is_active: true, features: {} }] };
        if (path.endsWith("/eol/summary")) json = { base: { include_in_analytics: false }, findings: { eol: 0, extended: 0, upcoming: 0 } };
        if (path.includes("/zones/of-host/")) json = { zones: [], candidates: [], conflict: false };
        if (path.endsWith("/vulnerabilities/list")) json = { items: [{ ...finding, descr_id: 12, products: [finding.product], hosts: 1, total: 1, patchable: 1 }], total: 1 };
        if (path.endsWith("/vulnerabilities/hosts")) {
          assert.equal(url.searchParams.get("descr_id"), "12");
          assert.equal(route.request().headers()["x-source-id"], expectedSource);
          json = { items: [host], total: 1 };
        }
        if (path.endsWith("/vulnerabilities/hosts/7")) {
          assert.equal(url.searchParams.get("descr_id"), "12");
          json = { host, items: [finding], counts: { critical: 1, high: 0, warning: 0 }, fetched_at: at, total: 1 };
        }
        if (path.endsWith("/quick/preview")) json = { total: 1, items: [], columns: [], doc: { tables: [], metrics: [], conditions: [], notes: [] } };
        if (path.endsWith("/events/summary")) {
          json = { totals: { detections: 1, notcured: 0, attacks: 0, resolved: 0 }, hosts: { detections: 1, notcured: 0, attacks: 0, resolved: 0 },
            trend: [], top_hosts: [{ ...host, n: 1, notcured: 0, attacks: 0 }], top_threats: [{ kind: "threat", name: "Example.Test", n: 1, hosts: 1 }] };
        }
        if (path.endsWith("/events/hosts")) json = { items: [{ ...host, host_known: true, events: 1 }], total: 1 };
        if (path.endsWith("/events")) json = { items: [{ event_id: 1, host_id: 7, host_known: true, host: host.name,
          at, type: "detected", type_title: "Обнаружена угроза", threat: "Example.Test" }], total: 1 };
        await route.fulfill({ json });
      });
      await page.goto(base + "/vulnerabilities?tab=list");
      await page.getByRole("button", { name: "Основание критичности KLA10001" }).click();
      await page.getByText("Критичность по данным Kaspersky Security Center", { exact: true }).waitFor();
      await page.getByRole("button", { name: /Показать компьютеры с этой уязвимостью/ }).click();
      const drawer = page.getByRole("dialog");
      const device = drawer.getByRole("link", { name: host.name, exact: true });
      const link = new URL(await device.getAttribute("href"), base);
      assert.equal(link.searchParams.get("descr_id"), "12");
      assert.equal(link.searchParams.get("source_id"), sid);
      const report = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await drawer.getByRole("button", { name: "Сформировать отчёт" }).click();
      const body = (await report).postDataJSON();
      assert.deepEqual(body.params.descr_ids, [12]);
      assert.deepEqual(body.source_ids, [sid]);
      await page.goto(link.href);
      await page.getByRole("button", { name: "Подробности оценки KLA10001" }).click();
      await page.getByText("Программа A · 1.2.3", { exact: true }).waitFor();
      await page.getByRole("link", { name: "CVE-2026-0001", exact: true }).last().waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

      expectedSource = other;
      await page.goto(base + `/vulnerabilities?tab=list&descr_id=12&source_id=${other}&include_inactive=1`);
      const linked = drawer.getByRole("link", { name: host.name, exact: true });
      const linkedHref = new URL(await linked.getAttribute("href"), base);
      assert.equal(linkedHref.searchParams.get("source_id"), other);
      assert.equal(linkedHref.searchParams.get("descr_id"), "12");

      await page.goto(base + "/events?days=30");
      const devices = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/events/hosts"));
      await page.getByRole("button", { name: "1: Устройства · Обнаружено угроз" }).click();
      const hostQuery = new URL((await devices).url()).searchParams;
      assert.equal(hostQuery.get("days"), "30");
      assert.equal(hostQuery.get("group"), "detections");
      const events = page.waitForRequest(r => new URL(r.url()).searchParams.get("host_id") === "7");
      await drawer.getByRole("button", { name: "1: Показать события · test-pc" }).click();
      const eventQuery = new URL((await events).url()).searchParams;
      assert.equal(eventQuery.get("days"), "30");
      assert.equal(eventQuery.get("type"), "detected,suspicious");
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
