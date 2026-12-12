const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const now = "2026-01-21T11:00:00Z";
const latest = { id:"example-run", started_at:now, finished_at:now, status:"ok", kind_ru:"Контрольная", domain:"example.local", stats:{} };
const finding = {key:"example:pne",code:"pne",title:"Пароль без срока действия",severity:"high",open:1,total:1,status:"violation",
  login:"example",name:"Тестовый пользователь",guid:"example-user",ou:"Lab",category_ru:"Сотрудник",basis:"DONT_EXPIRE_PASSWORD",first_seen:now,runs_n:2};
const state = { latest, previous:{...latest,id:"previous"}, schedule:{enabled:false}, policy:{pwd_days:{user:90,admin:60}}, by_code:[finding],open:1 };
const card = { ...finding, title:"Сотрудник", run:latest, upn:"example@example.local", category:"user", category_basis:[], state:"активна", privileged:[], groups:[],
  enabled:true, events:[], history:[], pne:true, findings:[{...finding,key:"example:idle",code:"idle",title:"Нет активности",basis:"Срок без входов превышен"},finding] };
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [1440,390]) {
      const page = await browser.newPage({viewport:{width,height:900}});
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      page.setDefaultTimeout(7500);
      let hasSource = true, failAccounts = true;
      await page.route("**/api/v1/**", async route => {
        const {pathname:path, searchParams} = new URL(route.request().url());
        const previous = {...state.previous, domain:"previous.example.local", policy:{inactive_days:120}};
        const viewed = searchParams.get("run") === previous.id ? previous : latest;
        let json = {items:[],total:0};
        if (path.endsWith("/auth/me")) json = {user:{id:"example",display_name:"Тест",role:"security",is_security:true}, csrf_token:"example",site_name:"KAV Checker",activity_days:30,default_theme:"night"};
        if (hasSource && path.endsWith("/auth/sources")) json = {current:"one",items:[{id:"one",name:"Учебный",is_active:true,features:{}}]};
        if (path.endsWith("/adaudit/state")) json = {...state,viewed};
        if (path.endsWith("/adaudit/accounts") && failAccounts) {
          failAccounts = false;
          return route.fulfill({status:503,json:{detail:"Данные временно недоступны"}});
        }
        if (path.endsWith("/adaudit/findings")) json = {items:[finding], total:1};
        if (path.endsWith("/adaudit/accounts/example-user")) json = {...card,run:viewed};
        if (path.endsWith("/adaudit/logons")) json = {items:[{id:"example-logon",login:card.login,guid:card.guid,name:card.name,
          domain:"example.local",computer:"pc.example.local",at:now,kind:"ksc",precision:"observed",logon_type:null,source:"Учебный"}],total:1};
        if (path.endsWith("/adaudit/parallel-sessions")) json = {items:[{id:"session",guid:card.guid,name:card.name,account:card.upn,
          domain:"example.local",hosts_n:1,hosts:[{host:"pc.example.local"}],days:2,last_at:now,sources:"Учебный"}],total:1,
          coverage:[{id:"one",name:"Учебный",fresh:true,polled_at:now}]};
        if (path.endsWith("/quick/preview")) json = {total:1,items:[],columns:[],doc:{tables:[],metrics:[],conditions:[],notes:[]}};
        await route.fulfill({json});
      });
      const link = page.locator("tbody").getByRole("button",{name:"example",exact:true});
      const dialog = page.getByRole("dialog",{name:"example",exact:true});
      const findings = base+"/adaudit?tab=findings&severity=high&code=pne&exclude_ou=Archive&finding_q=example&history_q=obsolete&parallel_q=obsolete";
      await page.goto(findings);
      await page.getByRole("columnheader",{name:"Важность",exact:true}).click();
      await page.locator("tbody").getByRole("button",{name:finding.title,exact:true}).click();
      await dialog.locator(".ada-cf").getByText(finding.title,{exact:true}).waitFor();
      await page.evaluate(()=>document.fonts.ready);
      if (process.env.KC_SHOTS) await page.screenshot({path:`${process.env.KC_SHOTS}/after-${width}.png`,animations:"disabled"});
      assert.match(await dialog.locator(".ada-cf > li").first().innerText(),/Выбрано/);
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      const preview = async (target, view, run=latest.id) => {
        const requested = page.waitForRequest(r=>r.url().endsWith("/quick/preview"));
        await target.getByRole("button",{name:"Сформировать отчёт",exact:true}).click();
        const {params} = (await requested).postDataJSON();
        assert.equal(params.view,view);
        if (view === "parallel") assert.equal(params.parallel_more,0);
        assert.equal(params.account_guid,card.guid);
        assert.equal(params.run,run);
        assert.deepEqual(params.exclude_ou,["Archive"]);
        await page.keyboard.press("Escape");
        await page.getByRole("dialog",{name:/^Замечания ·|^История входов|^Параллельные сеансы/}).waitFor({state:"hidden"});
      };
      await preview(dialog,"findings");
      for (const [action,path,view] of [["История входов","logons","logons"],["Сеансы KSC","parallel-sessions","parallel"]]) {
        if (!await dialog.isVisible()) await link.click();
        const requested = page.waitForRequest(r=>new URL(r.url()).pathname.endsWith("/adaudit/"+path));
        await dialog.getByRole("button",{name:action,exact:true}).click();
        const req = await requested;
        const params = new URL(req.url()).searchParams;
        assert.equal(params.get("account_guid"),card.guid);
        assert.equal(params.get("run"),latest.id);
        assert.equal(params.get("exclude_ou"),"Archive");
        assert(!params.get("q"));
        assert.equal(req.headers()["x-source-id"],"one");
        if (view === "parallel") assert.equal(params.get("parallel_more"),"0");
        await dialog.waitFor({state:"hidden"});
        await page.getByRole("button",{name:"К замечаниям"}).waitFor();
        await page.getByText("pc.example.local",{exact:true}).waitFor();
        assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
        if (process.env.KC_SHOTS) await page.screenshot({path:`${process.env.KC_SHOTS}/${view}-${width}.png`,animations:"disabled"});
        await preview(page,view);
        if (view === "parallel") await page.getByRole("tab",{name:/^Замечания/}).click();
        else await page.getByRole("button",{name:"К замечаниям"}).click();
        await page.waitForURL(u => u.searchParams.get("tab")==="findings");
        await link.waitFor();
        const restored = new URL(page.url()).searchParams;
        for (const key of ["code","severity","exclude_ou","finding_q"]) assert.equal(restored.get(key),new URL(findings).searchParams.get(key));
        assert.equal(restored.get("finding_desc"),"0");
        assert.equal(restored.get("run"),latest.id);
        assert(!restored.has("account_guid"));
      }
      if (width === 1440) {
        // Решение над списком обновляет и строки, и сводку вкладки.
        await page.getByRole("checkbox",{name:/^Выбрать: example,/}).check();
        await page.getByRole("button",{name:"Решение…"}).click();
        const refreshed = ["state","findings"].map(endpoint =>
          page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/adaudit/"+endpoint)));
        await page.getByRole("button",{name:"Сохранить",exact:true}).click();
        await Promise.all(refreshed);
      }
      // Устранённое замечание доступно только в предыдущей проверке.
      await page.goto(findings+"&gone=1&run="+latest.id);
      const accountRequest = page.waitForRequest(r=>new URL(r.url()).pathname.endsWith("/accounts/example-user"));
      await link.click();
      assert.equal(new URL((await accountRequest).url()).searchParams.get("run"),state.previous.id);
      await preview(dialog,"findings",state.previous.id);
      await dialog.getByRole("button",{name:"История входов",exact:true}).click();
      await page.locator(".ada-runline").getByText(/previous.example.local/).waitFor();
      await page.getByText("pc.example.local",{exact:true}).waitFor();
      await preview(page,"logons",state.previous.id);
      await page.getByRole("button",{name:"К замечаниям"}).click();
      await link.waitFor();
      assert.equal(new URL(page.url()).searchParams.get("run"), latest.id);
      assert.equal(new URL(page.url()).searchParams.get("gone"), "1");
      await page.goto(base+"/adaudit?tab=accounts&cat=user&run=previous");
      const retry = page.getByRole("button",{name:"Повторить",exact:true});
      await retry.waitFor();
      assert.equal(await page.getByText("Учётных записей нет").count(),0);
      assert(await page.getByRole("button",{name:"Сформировать отчёт",exact:true}).isDisabled());
      await retry.click();
      await page.getByText("Учётных записей нет").waitFor();
      const request = page.waitForRequest(r=>new URL(r.url()).pathname.endsWith("/adaudit/accounts"));
      await page.getByRole("tab",{name:"Активность",exact:true}).click();
      assert(!new URL((await request).url()).searchParams.get("category"));
      await page.getByText("Не входили > 120 дн.",{exact:true}).waitFor();
      hasSource = false;
      await page.goto(findings);
      await link.click();
      await dialog.getByRole("button",{name:"История входов"}).waitFor();
      assert.equal(await dialog.getByRole("button",{name:"Сеансы KSC"}).count(),0);
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err=>{ console.error(err); process.exitCode = 1; });
