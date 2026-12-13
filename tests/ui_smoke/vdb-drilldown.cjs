const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const sid = "00000000-0000-4000-8000-000000000075";
const sid2 = "00000000-0000-4000-8000-000000000076";
const cve = "CVE-2099-0010";
const finding = {
  source_id:sid,source:"Учебный источник",kind:"app",kind_ru:"Программа",subject:"example-runtime",title:"Example Runtime",
  version:"2.1.30",publisher:"Example",eol_product:"example-runtime",eol_label:"Example Runtime",eol_release:"2.1",
  severity:"critical",severity_ru:"Критическая",status:"eol",status_ru:"Поддержка закончилась",hosts_active:1,hosts:1,
  eol_from:"2023-08-15",days_left:-100,condition:"Дата стандартной поддержки прошла",confidence_ru:"Высокая уверенность"
};
const v = {
  key:cve,title:"Проверка Example Runtime",score:9.8,score_version:"3.1",score_source:"nvd",severity:"critical",
  severity_basis:"cvss",severity_ru:"Критическая",exploited:false,description:"Сведения из тестового источника",ids:[cve],sources:["nvd"],
  products:["Example Runtime"],records:[],differences:[],cvss:null,
  infrastructure:{catalog:true,matches:[{product_key:finding.subject,product:finding.title,version:finding.version,
    status:"confirmed",status_ru:"Подтверждено источником",basis:"Версия входит в диапазон источника",hosts:1,installs:1}]}
};
const source = {id:sid,name:"Учебный источник",host:"ksc.example.local",is_active:true,features:{},last_check_ok:true,database:"KAV"};
const otherSource = {...source,id:sid2,name:"Резервный учебный источник"};
const device = {host_id:7,name:"pc-example-07",ip:"192.0.2.7",os:"Example OS",group:"Учебная группа",last_connected:null,online:true};
const empty = {items:[],total:0};
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390,1440]) {
      const page = await browser.newPage({viewport:{width,height:900},reducedMotion:"reduce"});
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      page.setDefaultTimeout(12000);
      await page.route("**/api/v1/**", async route => {
        const {pathname} = new URL(route.request().url());
        let json = empty;
        if (pathname.endsWith("/auth/me")) json = {user:{id:"example",display_name:"Тест",role:"analyst",local:true},csrf_token:"test",site_name:"KAV Checker",activity_days:30,default_theme:"night",current_source_id:sid};
        if (pathname.endsWith("/auth/sources")) json = {items:[source,otherSource],current:sid};
        if (pathname.endsWith("/eol/summary")) json = {base:{include_in_analytics:true},findings:{eol:1,extended:0,upcoming:0},devices:{eol:1}};
        if (pathname.endsWith("/eol/infra")) json = {items:[finding],total:1};
        if (pathname.endsWith("/eol/infra/hosts")) json = {items:[device],total:1};
        if (pathname.endsWith("/vdb/sources")) json = {vulns:3,items:[
          {key:"nvd",title:"NVD",url:"https://nvd.nist.gov/",records:2,status:"ok",enabled:true,interval_hours:24,runs:[]},
          {key:"eol",title:"endoflife.date",url:"https://endoflife.date/",records:1,status:"error",enabled:true,last_error:"Ошибка учебной загрузки",interval_hours:24,runs:[]},
        ]};
        if (pathname.endsWith("/vdb/vulns")) json = {items:[v],total:1};
        if (pathname.endsWith("/vdb/vulns/"+cve)) json = v;
        if (pathname.endsWith("/vdb/lookup")) json = {local:v,live:null,infrastructure:v.infrastructure};
        if (pathname.endsWith("/quick/preview")) json = {total:1,items:[],columns:[],doc:{tables:[],metrics:[],conditions:[],notes:[]}};
        await route.fulfill({json});
      });
      await page.goto(base+"/vdb?tab=mine");
      await page.getByRole("radio",{name:"EOL · 1",exact:true}).click();
      const grid = page.getByRole("table").first();
      const showDevices = grid.getByRole("button",{name:/^1: Показать устройства · Example Runtime/});
      await showDevices.waitFor();
      const bounds = await showDevices.boundingBox();
      assert(bounds && bounds.x + bounds.width <= width, "Счётчик устройств виден на узком экране");
      const fetchDevices = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/eol/infra/hosts"));
      await showDevices.click();
      const p = new URL((await fetchDevices).url()).searchParams;
      assert.deepEqual([p.get("source_id"),p.get("subject"),p.get("version")],[sid,finding.subject,finding.version]);
      const drawer = page.getByRole("dialog",{name:finding.title,exact:true});
      await drawer.getByRole("link",{name:device.name}).waitFor();
      await drawer.getByText(finding.condition,{exact:false}).waitFor();
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await drawer.getByRole("button",{name:"Сформировать отчёт"}).click();
      const body = (await preview).postDataJSON();
      assert.equal(body.kind,"quick_eol");
      assert.deepEqual(body.source_ids,[sid]);
      assert.deepEqual(body.params.finding,{source_id:sid,kind:finding.kind,subject:finding.subject,version:finding.version});
      await page.keyboard.press("Escape");
      await page.keyboard.press("Escape");
      await grid.getByRole("button",{name:/Основание критичности · Example Runtime/}).click();
      await drawer.getByText(finding.condition,{exact:false}).waitFor();
      await page.keyboard.press("Escape");
      const summaryPreview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.getByRole("button",{name:"Сформировать отчёт"}).click();
      const summary = (await summaryPreview).postDataJSON();
      assert.equal(summary.kind,"quick_eol");
      assert.deepEqual(summary.source_ids,[sid]);
      assert.equal(summary.params.finding_sort,"severity");
      await page.keyboard.press("Escape");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));

      const cardRequest = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/vdb/vulns/"+cve));
      await page.goto(base+`/vdb?tab=search&q=${cve}&v=${cve}&source_id=${sid2}`);
      assert.equal((await cardRequest).headers()["x-source-id"],sid2);
      const cveDrawer = page.getByRole("dialog",{name:cve,exact:true});
      const href = await cveDrawer.getByRole("link",{name:/1 · Компьютеры с Example Runtime/}).getAttribute("href");
      assert.equal(href,`/software/p/${finding.subject}?source=${sid2}&v=${finding.version}`);
      await cveDrawer.getByText("Версия входит в диапазон источника",{exact:true}).waitFor();
      const cvePreview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await cveDrawer.getByRole("button",{name:"Сформировать отчёт"}).click();
      const cveBody = (await cvePreview).postDataJSON();
      assert.deepEqual(cveBody.source_ids,[sid2]);
      assert.deepEqual(cveBody.params.vuln_keys,[cve]);
      await page.goto(base+"/vdb?tab=sources");
      await page.getByRole("button",{name:"1 · Записи endoflife.date",exact:true}).click();
      const sourceDrawer = page.getByRole("dialog",{name:"endoflife.date",exact:true});
      await sourceDrawer.getByText("Ошибка учебной загрузки",{exact:true}).waitFor();
      const sourcePreview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await sourceDrawer.getByRole("button",{name:"Сформировать отчёт"}).click();
      assert.deepEqual((await sourcePreview).postDataJSON().params.source_keys,["eol"]);
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => {console.error(err); process.exitCode = 1;});
