const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const now = "2026-12-09T08:00:00Z";
const stats = { accounts: 628, enabled: 628, pwd_gt180: 52, pwd_le180: 142, pwd_le90: 243, pwd_le30: 190, pwd_unknown: 1,
  pne: 43, cat_user: 522, cat_admin: 25, cat_service: 71, cat_temp: 8, cat_contractor: 2, fixed_since_prev: 14 };
const latest = { id:"example-run", started_at:now, finished_at:now, status:"ok", kind_ru:"Контрольная", domain:"example.local", stats };
const by_code = [
  ["krbtgt_overdue","Пароль KRBTGT не менялся более 180 дней","critical",1],
  ["pne","Пароль без срока действия","critical",39,4],
  ["idle","Учётная запись не используется","high",18],
  ["age","Пароль не менялся дольше срока категории","high",12],
  ["reset","После сброса пароль не изменён","high",4],
  ["empty","Нет сведений о последнем входе","medium",3],
  ["category","Категория требует проверки","low",6],
].map(([code,title,severity,open,exception=0]) => ({code,title,severity,open,exception,total:open+exception,in_progress:0,status:"violation"}));
by_code[1].levels = {critical:2, high:10, medium:27};
by_code[2].levels = {high:12, medium:6};
by_code[3].levels = {high:2, medium:10};
by_code[4].levels = {high:2, medium:2};
const checks = [
  {code:"des_only",title:"Для Kerberos разрешены только ключи DES",extended:true,advice:"Проверьте поддержку AES у зависимых служб."},
  {code:"pne",title:"Пароль без срока действия",extended:false,advice:"Проверьте основание исключения."},
];
const state = { latest, checks, previous:{...latest,id:"previous"}, schedule:{enabled:false}, policy:{pwd_days:{user:90,admin:60}},
  by_code, open:83, exceptions:4, krbtgt:{password_set_at:"2026-05-01T00:00:00Z",age_days:222},
  workload:{severity:{critical:3, high:26, medium:48, low:6}, open:52, in_progress:25, fixed:6, exception:4, fresh:13, carried:69, reopened:3} };
(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [390,1440]) {
      const page = await browser.newPage({viewport:{width,height:900}});
      const errors = [];
      page.on("pageerror", e => errors.push(e.message));
      page.setDefaultTimeout(12000);
      await page.route("**/api/v1/**", async route => {
        const path = new URL(route.request().url()).pathname;
        let json = {items:[],total:0};
        if (path.endsWith("/auth/me")) json = {user:{id:"example",display_name:"Тест",role:"admin",is_admin:true,is_security:true},csrf_token:"example",site_name:"KAV Checker",activity_days:30,default_theme:"night"};
        if (path.endsWith("/adaudit/state")) json = state;
        if (path.endsWith("/adaudit/findings") && new URL(route.request().url()).searchParams.get("code")==="pne")
          json = {items:[{...by_code[1],key:"example-key",login:"example",guid:"example-user",basis:"DONT_EXPIRE_PASSWORD",first_seen:now,runs_n:1}],total:1};
        if (path.endsWith("/adaudit/ous")) json = {items:[{ou:"Lab",accounts:5,enabled:5,open:2,high:0,with_findings:2}]};
        if (path.endsWith("/quick/preview")) json = {total:1,items:[],columns:[],doc:{tables:[],metrics:[],conditions:[],notes:[]}};
        await route.fulfill({json});
      });
      const overview = base + "/adaudit?exclude_ou=Archive&finding_q=obsolete&severity=low&carried=1";
      const open = async name => {
        const request = page.waitForRequest(r => new URL(r.url()).pathname.endsWith("/adaudit/findings"));
        await page.getByRole("button",{name}).click();
        const params = new URL((await request).url()).searchParams;
        assert.equal(params.get("exclude_ou"),"Archive");
        assert(!params.get("q"));
        return params;
      };
      await page.goto(overview);
      await page.getByText("Разбор замечаний").waitFor();
      const profile = page.getByRole("button", {name:/Меню пользователя.*Тест/});
      await profile.focus();
      await page.keyboard.press("Enter");
      assert.equal(await profile.getAttribute("aria-expanded"), "true");
      await page.keyboard.press("Escape");
      assert.equal(await profile.getAttribute("aria-expanded"), "false");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.getByText(/Правила аудита ·/).click();
      await page.getByText("Новый запуск",{exact:true}).waitFor();
      const rule = await open(/Все замечания · Пароль без срока действия/);
      assert.equal(rule.get("code"),"pne");
      assert(!rule.get("decision"));
      await page.getByText("Что проверить",{exact:true}).click();
      await page.getByText(/Проверьте основание исключения/).waitFor();
      await page.goBack();
      assert.equal((await open(/Критические и высокие.*29/)).get("severity"),"high_or_critical");
      await page.goBack();
      assert.equal((await open(/^Высокие/)).get("severity"),"high");
      await page.goBack();
      await page.getByText("Решение",{exact:true}).click();
      assert.equal((await open(/^В работе/)).get("decision"),"in_progress");
      await page.goBack();
      assert.equal((await open(/^Найдены после устранения/)).get("reopened"),"true");
      await page.goBack();
      const p = await open(/^Новые/);
      assert.equal(p.get("fresh"),"true");
      assert.notEqual(p.get("carried"),"true");
      const preview = page.waitForRequest(r => r.url().endsWith("/quick/preview"));
      await page.getByRole("button",{name:/Сформировать отчёт/}).click();
      const {params} = (await preview).postDataJSON();
      assert.equal(params.fresh,true);
      assert.deepEqual(params.exclude_ou,["Archive"]);
      assert.equal(params.run,latest.id);
      assert.deepEqual(errors,[]);
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
