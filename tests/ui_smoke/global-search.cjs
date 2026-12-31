const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    page.setDefaultTimeout(6000);
    const errors = [], requests = [];
    let retry = true, role = "admin", blocked;
    const slow = new Promise(resolve => { blocked = resolve; });
    page.on("pageerror", e => errors.push(e.message));
    page.on("console", msg => { if (msg.text().includes("same key")) errors.push(msg.text()); });
    const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
    await page.route("**/api/v1/**", async route => {
      const req = route.request();
      const url = new URL(req.url()), path = url.pathname, q = url.searchParams.get("q");
      const scope = req.headers()["x-source-id"];
      if (q) requests.push({ path, q, scope });
      let json = { items: [], total: 0 };
      if (path.endsWith("/auth/me")) json = {
        user: { id: "example", role, display_name: "Тест", is_admin: role === "admin", is_security: role === "admin" },
        csrf_token: "example", site_name: "KAV Checker", activity_days: 30, default_theme: "night",
      };
      if (path.endsWith("/auth/sources")) json = {
        current: "demo", items: ["demo", "branch"].map(id => ({ id, name: id, is_active: true, features: {} })),
      };
      if (path.endsWith("/overview/attention")) json = { scope: { ok: 1, sources: 1 }, security: {}, totals: {} };
      if (path.endsWith("/bi/summary")) json = { items: [{ id: "bi", name: "Тест" }], can_people: role !== "viewer" };
      if (path.endsWith("/hosts") && q) {
        if (q === "slow") await slow;
        json = { items: scope === "all"
          ? ["demo", "branch"].map(source => ({ source, source_id: source, host_id: 1, name: q + "-pc" }))
          : Array.from({ length: 5 }, (_, i) => ({ host_id: i + 1, name: q + "-pc-" + i, ip: "192.0.2." + (i + 1) })) };
      }
      if (path.endsWith("/catalog") && q) {
        if (q === "demo" && retry) { retry = false; return route.fulfill({ status: 503, json: { detail: "Недоступно" } }); }
        json = { items: (scope === "all" ? ["demo", "branch"] : [scope]).map(source => ({ source, source_id: source, key: "editor", name: q + "-editor" })) };
      }
      await route.fulfill({ json });
    });
    const field = page.getByRole("combobox", { name: "Поиск по приложению" });
    const list = page.locator(".gs-results");
    const option = (title) => list.getByRole("option").filter({ hasText: title });
    const selected = list.locator('[aria-selected="true"]');
    await page.goto(base);
    await page.locator(".gsearch.page").waitFor();
    await page.evaluate(() => document.dispatchEvent(new KeyboardEvent("keydown", { code: "KeyK", key: "л", ctrlKey: true })));
    await option("Обзор").waitFor();
    await page.waitForFunction(() => document.activeElement?.getAttribute("role") === "combobox");   // фокус ставится кадром позже
    await field.fill("demo");
    await page.getByText("Неполные данные · программы").waitFor();
    await option("demo-pc").first().waitFor();
    assert(requests.some(r => r.q === "demo" && r.scope === "demo"));
    await page.getByRole("button", { name: "Повторить поиск" }).click();
    await option("demo-editor").first().waitFor();
    await option("demo-pc").first().waitFor();
    assert.equal(await page.locator(".gs-errors").count(), 0);
    await field.press("ArrowUp");
    assert.equal(await selected.evaluate(e => e.id === document.activeElement.getAttribute("aria-activedescendant")), true);
    assert.equal(await list.evaluate(e => e.scrollTop > 0), true);
    await field.press("ArrowDown");
    assert.equal(await list.evaluate(e => e.scrollTop <= e.querySelector('[aria-selected="true"]').offsetTop), true);
    const started = page.waitForRequest(r => r.url().includes("/hosts?q=slow"));
    await field.fill("slow");
    await started;
    await option("slow-editor").waitFor();
    await field.fill("d");
    await page.getByText("Введите ещё один символ").waitFor();
    const replied = page.waitForResponse(r => r.url().includes("/hosts?q=slow"));
    blocked();
    await replied;
    await page.getByRole("button", { name: "Очистить поиск" }).click();
    await option("Обзор").waitFor();
    assert.equal(await option("slow-pc").count(), 0);
    await field.fill("Отчёты");
    assert.equal(await selected.locator("b").innerText(), "Отчёты");
    await field.press("Enter");
    await page.waitForURL("**/reports");
    await page.evaluate(() => localStorage.setItem("kc:scope-all", "1"));
    await page.reload();
    await page.locator(".src-btn").filter({ hasText: "Все источники" }).waitFor();
    for (const [query, name, target] of [
      ["demo", "demo-pc", "/hosts/1?source_id=branch"],
      ["app", "app-editor", "/software/p/editor?source=branch"],
    ]) {
      await page.goto(base + "/reports");
      await page.locator(".src-btn").filter({ hasText: "Все источники" }).waitFor();
      await page.keyboard.press("/");
      await field.fill(query);
      await option(name).filter({ hasText: "branch" }).click();
      await page.waitForURL(url => url.pathname + url.search === target);
    }
    assert(requests.some(r => r.path.endsWith("/hosts") && r.scope === "all" && r.q === "demo"));
    assert(requests.some(r => r.path.endsWith("/catalog") && r.scope === "all" && r.q === "app"));
    await page.goto(base);
    await page.locator(".gsearch.page").waitFor();
    await page.locator(".gs-cat").filter({ hasText: "Программы" }).click();
    await option("Операционные системы").waitFor();
    await field.fill("chosen");
    await option("chosen-editor").filter({ hasText: "branch" }).waitFor();
    assert(!requests.some(r => r.q === "chosen" && !r.path.endsWith("/catalog")));
    await field.press("Escape");
    for (const [q, name, endpoint] of [
      ["example", "Пользователи KSC", "/bi/ksc-users"],
      ["test", "Сотрудники по выгрузке BI", "/bi/people"],
    ]) {
      await page.keyboard.press("Control+k");
      await field.fill(q);
      const done = page.waitForRequest(req => req.url().includes(endpoint) && new URL(req.url()).searchParams.get("q") === q);
      await option(name).click();
      await done;
    }
    role = "viewer";
    await page.goto(base + "/reports");
    await page.locator(".src-btn").waitFor();
    for (const width of [1024, 740, 390]) {
      await page.setViewportSize({ width, height: 800 });
      await page.keyboard.press("Control+k");
      await field.fill("Аудит домена");
      assert.equal(await option("Аудит домена").count(), 0);
      assert.equal(await option("Сотрудники по выгрузке BI").count(), 0);
      const bounds = await page.locator(".gs-list").boundingBox();
      assert(bounds && bounds.x >= 0 && bounds.width + bounds.x <= width, JSON.stringify({ width, bounds }));
      await field.press("Escape");
      assert.equal(await list.count(), 0);
    }
    await page.locator(".gs-toggle").click();
    await page.locator(".gs-dismiss").click();
    assert.equal(await list.count(), 0);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
