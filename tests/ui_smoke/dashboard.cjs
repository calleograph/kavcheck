const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const source = {id:"demo", name:"Учебный", host:"example.local", database:"Тест", port:1433, is_active:true, features:{}};
const other = {...source, id:"example-2", name:"Резервный", host:"backup.example.local"};
const generated_at = "2026-01-21T11:00:00Z";
const periods = [7,30,60,90].map((days,i) => ({days, connected:[624,850,1020,1110][i], visible:540+i*64, av_installed:[617,843,1013,1103][i], av_running:[591,809,964,1030][i]}));
const points = [610,604,508,480,600,632,702,705,710,598,602,710,750,762,783,816,702,688,820,850]
  .map((active,i) => ({day:`2026-01-${String(i+1).padStart(2,"0")}`,active,total:1080+i*6})).filter((_,i) => i!==7);
const license = {groups:1,limit:1300,used:1170,free:130,share:90,valid:1,complete:true,next_expiry:"2026-05-01"};
function summary(days) {
  const active = periods.find(p=>p.days===days).connected;
  const totals = {total:1200, active, servers:110, workstations:active-140, other_os:30, inactive:1200-active, never:15,
    protected:active-158, av_installed:active-7, no_av:7, rtp_off:4, bases_old:125, stale_info:53, unknown:22, offline:106, license_expired:6};
  return {days, generated_at, labels:{}, scope:{sources:1,ok:1,duplicates:{}}, periods, totals,extra:{agent_installed:1188,av_any:1179},
    security:{vulns:213,hosts_crit:69, ext_crit_hosts:23, kes_patch:{confirmed:1,possible:4},eol:{os_devices:27,os_items:4,app_items:8,app_devices:36}},
    licenses:{totals:license,groups:[{...license,key:"demo",product:"Пример",state:"active",expires_at:license.next_expiry,origin:[],notes:[],sources:[source]}]},
    sources:[{...source,...totals,ksc_version:"15",synced_at:generated_at,license},{...other, active:5, snapshot:true,synced_at:generated_at}],trend:{points,since:points[0].day},
    pentest:{jobs:10,findings:16,confirmed:2}};
}
(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width:1440, height:900 } });
    page.setDefaultTimeout(9000);
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    let role = "admin", state = "ready";
    await page.route("**/api/v1/**", async route => {
      const url = new URL(route.request().url()), path = url.pathname;
      let json = {items:[],total:0};
      if (path.endsWith("/auth/me")) json = {user:{id:"example",role,display_name:"Тест",is_admin:role==="admin",is_security:role==="admin"},
        csrf_token:"example", site_name:"KAV Checker", activity_days:30, default_theme:"night"};
      if (path.endsWith("/auth/sources")) json = {current:source.id, items:[source,other]};
      if (path.endsWith("/overview")) {
        if (state === "error") return route.fulfill({ status:503, json:{ detail:"Временный сбой" } });
        json = summary(Number(url.searchParams.get("days")));
        if (state === "empty") {
          json.totals = null;
          json.scope.ok = 0;
          json.sources = [{...source,error:"Источник недоступен"}];
          json.periods = [];
          json.security = {vulns:null};
          json.licenses = {totals:{groups:0}};
          json.trend = {points:[],since:null};
        }
      }
      if (path.endsWith("/reports")) json = {items:[{id:"example",title:"Отчёт по устройствам",status:"done",created_at:generated_at}]};
      if (path.endsWith("/overview/hosts")) {
        const metric = url.searchParams.get("metric");
        const total = {license_expired:6,never:15,eol_apps:36,active:5,visible:540}[metric];
        const src = route.request().headers()["x-source-id"] === other.id ? other : source;
        json = {total,items:Array.from({length:total},(_,i) => ({host_id:i+1,name:`pc-${i+1}.example.local`,
          ip:`192.0.2.${i+1}`,os:"Пример ОС",group:"Пример",last_connected:url.searchParams.get("metric")==="never"?null:generated_at,source:src.name,source_id:src.id,online:false}))};
      }
      await route.fulfill({ json });
    });
    await page.goto(base+"/overview");
    await page.getByRole("button",{name:/Активные серверы: 110.*Показать устройства/}).waitFor();
    await page.evaluate(() => document.fonts.ready);
    for (const [width,height,theme] of [[1440,900,"night"],[390,844,"night"],[1280,800,"glass"],[1024,680,"grove"],[720,520,"aurora"],[360,560,"night"]]) {
      await page.setViewportSize({width,height});
      await page.evaluate(t=>document.documentElement.dataset.theme=t,theme);
      const refresh = page.getByRole("button",{name:"Обновить",exact:true});
      await refresh.click({trial:true});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Ширина окна " + width);
      assert(await page.locator(".ov-board .kpi").evaluateAll(rows=>rows.every(r=>r.scrollWidth<=r.clientWidth+1)));
      if (process.env.KC_SHOTS) await page.screenshot({animations:"disabled",path:`${process.env.KC_SHOTS}/after-${width}.png`});
    }
    await page.setViewportSize({width:1440,height:900});
    assert.equal(await page.locator(".ov-swatch").count(),4);
    assert.equal(await page.locator(".ov-composition .sp-seg").count(),4);
    assert.equal(await page.locator(".ov-plot .trend-line").evaluate(line => line.getAttribute("d").split("M").length - 1),2);
    const slider = page.getByRole("slider",{name:/Активные компьютеры/});
    await slider.press("ArrowLeft");
    assert.match(await slider.getAttribute("aria-valuetext"),/19.01.2026, активных 820/);
    await slider.press("Home");
    assert.match(await slider.getAttribute("aria-valuetext"),/01.01.2026/);
    await slider.click({position:{x:2,y:40}});
    assert.match(await slider.getAttribute("aria-valuetext"),/01.01.2026/);
    await page.getByText("Есть пропуски").waitFor();
    await page.getByRole("button",{name:/^7 дней/}).click();
    await page.getByRole("button",{name:/Активные за 7 сут: 624/}).waitFor();
    const dialog = page.getByRole("dialog");
    for (const [name,metric] of [[/Агент ни разу/,"never"],[/ПК с программами/,"eol_apps"],[/ПК с истёкшей/,"license_expired"]]) {
      const loaded = page.waitForRequest(r=>r.url().includes("/overview/hosts?"));
      await page.getByRole("button",{name}).click();
      const request = await loaded;
      const params = new URL(request.url()).searchParams;
      assert.equal(params.get("metric"),metric);
      assert.equal(params.get("days"),"7");
      assert.equal(request.headers()["x-source-id"],source.id);
      await dialog.getByText("pc-1.example.local",{exact:true}).waitFor();
      await dialog.getByRole("button",{name:/Сформировать отчёт/}).waitFor();
      if (process.env.KC_SHOTS && metric === "license_expired") await page.screenshot({animations:"disabled",path:`${process.env.KC_SHOTS}/license.png`});
      await page.keyboard.press("Escape");
      await dialog.waitFor({state:"hidden"});
    }
    for (const [label, expectedSource, expectedMetric] of [
      [/Видны в сети за 7 сут/, source.id, "visible"],
      [/Резервный · Активные компьютеры/, other.id, "active"],
    ]) {
      const loaded = page.waitForRequest(r => r.url().includes("/overview/hosts?"));
      await page.getByRole("button", { name: label }).click();
      const request = await loaded;
      const params = new URL(request.url()).searchParams;
      assert.equal(params.get("metric"), expectedMetric);
      assert.equal(params.get("days"), "7");
      assert.equal(request.headers()["x-source-id"], expectedSource);
      await dialog.getByRole("link", { name:"pc-1.example.local", exact:true }).waitFor();
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await dialog.getByRole("button", { name:"Сформировать отчёт" }).click();
      const body = (await preview).postDataJSON();
      assert.deepEqual(body.source_ids, [expectedSource]);
      assert.equal(body.params.days, 7);
      assert.equal(body.params.metric, expectedMetric);
      const report = page.getByRole("dialog", { name: /^Сводка:/ });
      await report.getByRole("button", { name: "Закрыть", exact: true }).click();
      await report.waitFor({state:"hidden"});
      if (process.env.KC_SHOTS && expectedSource === other.id) await page.screenshot({animations:"disabled",path:`${process.env.KC_SHOTS}/source-hosts.png`});
      await dialog.getByRole("button", { name: "Закрыть", exact: true }).click();
      await dialog.waitFor({state:"hidden"});
    }
    const refresh = page.getByRole("button",{name:"Обновить",exact:true});
    state = "error";
    await refresh.click();
    await page.getByText(/последней успешной загрузки/).waitFor();
    assert(await page.getByRole("button",{name:/Активные за 7 сут: 624/}).isVisible());
    await page.reload();
    await page.getByText(/чтобы повторить запрос/).waitFor();
    assert.equal(await page.locator(".ov-board .skel").count(),0);
    state = "empty";
    await refresh.click();
    await page.getByText(/Данные источников сейчас недоступны/).waitFor();
    assert.equal(await page.locator(".ov-meter").count(),0);
    assert.equal(await slider.count(),0);
    role = "viewer";
    state = "ready";
    await page.reload();
    await page.getByRole("button",{name:/ПК с программами/}).click();
    await dialog.getByText("pc-1.example.local",{exact:true}).waitFor();
    assert.equal(await page.getByRole("button",{name:/Сформировать отчёт/}).count(),0);
    assert.deepEqual(errors,[]);
  } finally { await browser.close(); }
})().catch(err=>{ console.error(err); process.exitCode = 1; });
