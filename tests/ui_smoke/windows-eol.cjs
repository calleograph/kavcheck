const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const now = "2026-12-11T08:00:00Z";
const software = ["8.0.9","8.0.11"].map(version => ({name:"Microsoft .NET Runtime",kind:"software",version,state:"present",status:"Запись реестра ПО KSC",start_type:""}));
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390,1440]) {
      const page = await browser.newPage({viewport:{width,height:900}});
      const errors = [];
      let uploaded = false;
      page.on("pageerror", e => errors.push(e.message));
      page.setDefaultTimeout(12000);
      await page.route("**/api/v1/**", async route => {
        const url = new URL(route.request().url()), path = url.pathname;
        let json = {items:[],total:0};
        if (path.endsWith("/auth/me")) json = {user:{id:"example",display_name:"Тест",role:"admin",is_admin:true,is_security:true,local:true},csrf_token:"example",site_name:"KAV Checker",activity_days:30,default_theme:"night"};
        if (path.endsWith("/inv/meta")) json = { refs:[],zones:[],perms:["import"],props:[],roles:{},cls:{server:"Сервер"},st:{use:"В эксплуатации"},settings:{} };
        if (path.endsWith("/inv/assets/1")) json = {id:1,inv_no:"ИТ-001",label:"Тестовый сервер",cls:"server",st_cls:"use",status:"В эксплуатации",ksc_host_id:1,ksc_link:"confirmed",serial:"EXAMPLE-001",can:{},version:3,props_text:{},props:{},children:[],licenses:[],files:[],docs:[]};
        if (path.endsWith("/os-components")) {
          const ksc = url.searchParams.get("kind")==="software" || url.searchParams.get("evidence_source")==="ksc";
          json = { source:ksc?"Kaspersky Security Center":"Локальный снимок Windows", computer:"example",observed_at:now,
            sections:ksc?{os:"partial",software:"partial",kb:"partial",feature:"unknown",service:"unknown",file:"unknown"}:{os:"ok",feature:"ok"},
            software_read_at:ksc?now:null,items:ksc?software:[],total:ksc?2:0 };
        }
        if (path.endsWith("/quick/preview")) json = {total:2,items:[],columns:[],doc:{tables:[],metrics:[],conditions:[],notes:[]}};
        if (path.endsWith("/vdb/sources")) json = { items:[{key:"eol",title:"Сроки поддержки",url:"https://endoflife.date",status:"never",
          settings:{},records:0,enabled:false,requested:uploaded,upload:true,attempts:[],runs:[],interval_hours:24,mode:"full"}],ecosystems:[],storage:{db_bytes:0,tmp_bytes:0,free_bytes:100},vulns:0 };
        if (path.endsWith("/vdb/journal")) json={items:[],kinds:[],counts_24h:{},bytes:0,limit_bytes:1024};
        if (path.endsWith("/eol/upload")) {uploaded = true;json={requested:true,bytes:route.request().postDataBuffer().length};}
        await route.fulfill({json,status:path.endsWith("/eol/upload")?202:200});
      });
      await page.goto(base+"/inventory/assets/1?tab=os_components");
      const source = page.getByRole("combobox",{name:"Источник",exact:true});
      await source.selectOption("local");
      if (width === 390) await page.getByRole("group",{name:"Доступность сведений"}).getByRole("button",{name:"Системное ПО KSC",exact:true}).click();
      else await page.getByRole("combobox",{name:"Раздел",exact:true}).selectOption("software");
      await page.getByText("8.0.11",{exact:true}).waitFor();
      assert.equal(await source.inputValue(),"");
      assert.equal(await page.getByText("8.0.9",{exact:true}).count(),1);
      await page.getByText(/Запись о пакете не подтверждает/).waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.getByRole("button",{name:/Сформировать отчёт/}).click();
      assert.equal((await preview).postDataJSON().params.os_component_filters.kind,"software");
      await page.keyboard.press("Escape");
      await page.getByRole("dialog").waitFor({state:"hidden"});
      const registry = page.waitForRequest(r=>new URL(r.url()).pathname.endsWith("/inv/assets"));
      await page.getByRole("link",{name:"Найти в реестре"}).first().click();
      assert.equal(new URL((await registry).url()).searchParams.get("installed_component"),software[0].name);
      await page.goto(base+"/admin?tab=sources&kind=vdb");
      const card = page.locator(".vdb-source").filter({hasText:"Сроки поддержки"});
      const upload = card.getByRole("button",{name:"Загрузить JSON"});
      await upload.waitFor();
      const request = page.waitForRequest(r=>r.url().endsWith("/vdb/sources/eol/upload"));
      const file = Buffer.from('{"result":[]}');
      await card.locator('input[type="file"]').setInputFiles({name:"example.json",mimeType:"application/json",buffer:file});
      const sent = await request;
      assert.deepEqual(sent.postDataBuffer(),file);
      assert.equal(sent.headers()["content-type"],"application/octet-stream");
      await card.getByRole("status").filter({hasText:"Загрузка в очереди"}).waitFor();
      assert(await upload.isDisabled());
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => {console.error(err); process.exitCode = 1;});
