const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const base = process.env.KC_URL ?? "http://127.0.0.1:44920";
const now="2026-12-09T08:00:00Z";
const model={name:"",ou:"Lab",category:"admin",category_ru:"Административная",state:"активна",last_logon:now,idle_days:1,pne:false,protected:true};
const members=[{...model,guid:"example-one",login:"example.one",pwd_age:101,added:false},{...model,guid:"example-two",login:"example.two",pwd_age:2,added:true}];
const removed=[{...model,guid:"example-three",login:"example.three",pwd_age:10}];
const settings={enabled:false,connection:"",ldap_filter:"",day_of_month:1,schedule_time:"03:00",timezone:"UTC",
  quarter_months:[1,4,7,10],per_dc_logon:false,pwd_days:{},inactive_days:90,new_days:30,grace_days:14,
  protected_users:false,admin_groups:[],keep_runs:12,events_keep_days:365,rules:[
    {category:"service",kind:"group",value:"Zeta",note:""},
    {category:"temp",kind:"group",value:"Alpha",note:""},
  ]};
(async()=>{
 const browser=await chromium.launch();
 try{
  for(const width of [390,1440]){
   const page=await browser.newPage({viewport:{width,height:850}});
   page.setDefaultTimeout(12000);
   const errors=[];
   page.on("pageerror", e=>errors.push(e.message));
   await page.route("**/api/v1/**", async route => {
     const url=new URL(route.request().url()), path=url.pathname.slice("/api/v1".length);
     let body={items:[],total:0};
     if(path==="/auth/me")body={user:{id:"example",display_name:"Администратор",role:"admin",is_admin:true,is_security:true,local:true},csrf_token:"example",site_name:"KAV Checker",activity_days:30,default_theme:"night"};
     if(path==="/adaudit/state")body={schedule:{enabled:false},latest:{id:"example-run",started_at:now,finished_at:now,status:"ok",kind_ru:"Контрольная",domain:"example.local",stats:{}},policy:{pwd_days:{}},open:0,by_code:[]};
     if(path==="/admin/settings/adaudit")body=route.request().method()==="PUT"?route.request().postDataJSON():settings;
     if(path==="/adaudit/groups"){
       const sort=url.searchParams.get("sort"), desc=url.searchParams.get("desc")==="true";
       const order=[...members,...removed].sort((a,b)=>(desc? -1 : 1)*(a.pwd_age-b.pwd_age)).map(row=>row.guid);
       body={prev:"2026-12-01T08:00:00Z",items:[{group:"Operators",members,removed, ...(sort==="pwd_age"?{order}:{})}]};
     }
     await route.fulfill({json:body});
   });
   await page.goto(base + "/adaudit?tab=groups");
   const tabs=page.getByRole("tablist",{name:"Раздел аудита"});
   await tabs.waitFor();
   await tabs.scrollIntoViewIfNeeded();
   const dimensions=await tabs.evaluate(e=>({width:e.clientWidth,scroll:e.scrollWidth,left:e.scrollLeft,scrollbar:getComputedStyle(e).scrollbarWidth}));
   assert.equal(dimensions.scrollbar,"thin");
   if(dimensions.scroll>dimensions.width){
     await tabs.hover();
     await page.mouse.wheel(0,-1000);
     await page.waitForFunction(()=>document.querySelector('[aria-label="Раздел аудита"]').scrollLeft===0);
     await tabs.hover();
     const y=await page.evaluate(()=>scrollY);
     await page.mouse.wheel(0,200);
     await page.waitForFunction(()=>document.querySelector('[aria-label="Раздел аудита"]').scrollLeft>0);
     assert.equal(await page.evaluate(()=>scrollY),y);
   }
   await tabs.getByRole("tab",{name:"Группы",exact:true}).press("End");
   const last=tabs.getByRole("tab",{name:"Проверки",exact:true});
   await tabs.locator("[aria-selected=true]").filter({hasText:"Проверки"}).waitFor();
   assert.equal(await last.getAttribute("aria-selected"),"true");
   assert(await last.evaluate(e=>e.offsetLeft+e.offsetWidth <= e.parentElement.scrollLeft+e.parentElement.clientWidth+1));
   await last.press("Home");
   await tabs.locator("[aria-selected=true]").filter({hasText:"Обзор"}).waitFor();
   assert.equal(await tabs.evaluate(e=>e.scrollLeft),0);
   await page.goto(base + "/adaudit?tab=groups");
   const password=page.getByRole("columnheader",{name:"Пароль",exact:true});
   const first=page.locator("tbody tr").first();
   await first.getByText("example.one",{exact:true}).waitFor();
   await password.click();
   assert.equal(await password.getAttribute("aria-sort"),"ascending");
   await first.getByText("example.two",{exact:true}).waitFor();
   assert.equal(await page.locator("tbody tr").nth(1).locator("td").first().innerText(),"example.three\nLab");
   await password.press("Enter");
   assert.equal(await password.getAttribute("aria-sort"),"descending");
   await first.getByText("example.one",{exact:true}).waitFor();
   const preview=page.waitForRequest(req=>req.url().includes("/api/v1/quick/preview"));
   await page.getByRole("button",{name:"Сформировать отчёт",exact:true}).click();
   const request=(await preview).postDataJSON();
   assert.equal(request.params.audit_sort,"pwd_age");
   assert.equal(request.params.audit_desc,true);
   assert.deepEqual(errors,[]);
   assert(await page.locator("body").evaluate(el=>el.scrollWidth<=el.clientWidth));
   if(width===1440){
     await page.goto(base + "/admin?tab=adaudit");
     const rules=page.locator(".ada-rules");
     const values=rules.getByRole("textbox",{name:"Значение",exact:true});
     await values.first().waitFor();
     assert.deepEqual(await values.evaluateAll(inputs=>inputs.map(input=>input.value)),["Zeta","Alpha"]);
     await rules.getByRole("columnheader",{name:"Значение",exact:true}).click();
     assert.deepEqual(await values.evaluateAll(inputs=>inputs.map(input=>input.value)),["Alpha","Zeta"]);
     await rules.getByRole("textbox",{name:"Пояснение",exact:true}).first().fill("Проверено");
     await values.last().press("Home");
     await values.last().pressSequentially("Aaa");
     assert.deepEqual(await values.evaluateAll(inputs=>inputs.map(input=>input.value)),["AaaZeta","Alpha"]);
     const saved=page.waitForRequest(req=>req.url().endsWith("/admin/settings/adaudit")&&req.method()==="PUT");
     await page.getByRole("button",{name:"Сохранить",exact:true}).click();
     assert.deepEqual((await saved).postDataJSON().rules.map(rule=>[rule.value,rule.note]),[["AaaZeta",""],["Alpha","Проверено"]]);
     assert.deepEqual(errors,[]);
   }
   await page.close();
  }
  console.log("Audit tabs scrolling, Groups sorting and rule editing after sorting passed.");
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exit(1)});
