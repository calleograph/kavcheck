const { chromium } = require("playwright");
const assert = require("node:assert/strict");
(async() => {
 const b=await chromium.launch();
 try {
  for(const width of [1440,390]) {
   const page=await b.newPage({viewport:{width,height:900}});
   const errors=[];
   page.on('pageerror',e=>errors.push(e.message));
   page.setDefaultTimeout(7500);
   let query,preview;
   const room = "Помещение 1";
   const locations = [{location_id:1,location:room,expected:2003,found:1254,moved_out:2,left:747,done:false}];
   await page.route("**/api/v1/**",async route=>{
      const url=new URL(route.request().url()),path=url.pathname;
      let json={items:[],total:0};
      if(path.endsWith('/auth/me')) json={user:{id:"example",role:"admin",is_admin:true,is_security:true,display_name:"Тест"},csrf_token:"example",site_name:"KAV Checker",activity_days:30,default_theme:"night"};
      if(path.endsWith('/inv/meta'))json={refs:[],zones:[],perms:["count","writeoff"],cfg:{},st:{}};
      if(path.endsWith('/counts/1'))json={id:1,title:"Сверка оборудования",no:"INV-001",status:"active",status_ru:"Идёт сканирование",location_id:1,location:room,started_at:"2026-01-01T10:00:00Z",stats:{expected:2003,checked:1256,by_state:{found:1254,pending:747,moved:2,extra:3,unknown:1,missing:0},user_diff:2,locations}};
      if(path.endsWith('/offline'))json={items:[],locations:[{id:1,path:room}],at:"2026-01-01T10:00:00Z"};
      if(path.endsWith('/locations'))json={items:[{id:1,path:room,name:room}],total:1};
      if(path.endsWith('/items')){
        query=Object.fromEntries(url.searchParams);
        const offset=Number(query.offset);
        const rows=query.state==="pending"?747:query.user_diff==="1"?2:2003;
        const count=Math.max(0,Math.min(rows-offset,Number(query.limit)));
        const items=Array.from({length:count},(_,i)=>({id:i+offset+1,asset_id:i+offset+1,expected:true,exp_location_id:1,exp_location:room,name:"Монитор",serial:"EX-"+(offset+i+1),inv_no:"INV-"+(offset+i+1),state:query.state==="pending"?"pending":"moved",state_ru:query.state==="pending"?"Ожидается":"В другом месте",found_location:"Помещение 2",found_at:"2026-01-01T13:00:00Z",found_by:"Оператор",user:"Сотрудник",user_diff:true,found_user:"Сотрудник 2"}));
        json={items,total:rows,offset,limit:Number(query.limit)};
      }
      if(path.endsWith('/quick/preview')) {preview=route.request().postDataJSON(); json={total:1,items:[],columns:[],doc:{tables:[],metrics:[],conditions:[],notes:[]}};}
      await route.fulfill({json});
   });
   await page.goto((process.env.KC_URL ?? "http://127.0.0.1:44920") + "/inventory/counts/1");
   await page.getByText("INV-2",{exact:true}).first().waitFor();
   assert.equal(query.room,"1");
   assert.equal(query.limit,"100");
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   await page.getByRole('button',{name:/Осталось проверить/}).click();
   await page.getByText("Ожидается",{exact:true}).filter({visible:true}).last().waitFor();
   assert.equal(query.state,"pending");
   await page.getByRole('button',{name:/Другой пользователь/}).first().click();
   await page.getByRole('checkbox',{name:"Выбрать INV-1"}).waitFor();
   assert.equal(query.user_diff,"1");
   const sorted=page.waitForRequest(r=>r.url().includes("sort=name"));
   await page.getByRole("columnheader",{name:"Наименование"}).press("Enter");
   await sorted;
   await page.getByRole('checkbox',{name:"Выбрать INV-1"}).check();
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   const report=page.waitForResponse(r=>r.url().endsWith("/quick/preview"));
   await page.getByRole('button',{name:"Отчёт по выбранным"}).click();
   await report;
   assert.equal(preview.params.count_items.sort,"name");
   assert.deepEqual(preview.params.count_items.item_ids,[1]);
   assert.equal(preview.params.view,"count_diff");
   assert.deepEqual(errors,[]);
   console.log(width,'passed');
   await page.close();
  }
 } finally {await b.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});
