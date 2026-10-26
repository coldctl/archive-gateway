// Run with Node and Playwright available (NODE_PATH may point to a shared installation).
const {chromium}=require('playwright');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
(async()=>{
const browser=await chromium.launch({channel:'chrome',headless:true});
const page=await browser.newPage({viewport:{width:1440,height:1050}});
const errors=[];page.on('pageerror',e=>errors.push(e.message));
fs.mkdirSync(path.join(__dirname,'../.verification'),{recursive:true});
const html=fs.readFileSync(path.join(__dirname,'../src/ui.html'),'utf8');
const schema=[['id','number'],['tenant_id','number'],['user_id','number'],['session_id','text'],['event_type','text'],['created_at','timestamp'],['country','text'],['is_authenticated','boolean']].map(([name,kind])=>({name,kind,data_type:kind}));
const dataset={id:'events',name:'user_events',tenant:'boolescale',source:'PostgreSQL / boolescale_main.public.user_events',record_count:2262482,size_bytes:336068608,min_timestamp:null,max_timestamp:null,schema,objects:Array.from({length:2263},(_,i)=>({id:String(i),stored:{key:'events/year=2026/month=10/part-'+String(i).padStart(5,'0')+'.parquet'},rows:1000}))};
let searchBody,empty=false,delay=0,exports=[],searchCalls=0,oidcSession=false;
await page.route('http://coldctl.test/**',async route=>{
const req=route.request(),url=new URL(req.url());let data;
if(url.pathname==='/')return route.fulfill({contentType:'text/html',body:html});
if(url.pathname==='/auth/session')return route.fulfill({json:{enabled:true,authenticated:oidcSession}});
if(url.pathname==='/auth/logout'){oidcSession=false;return route.fulfill({status:204});}
if(req.headers().authorization!=='Bearer test-credential'&&!(oidcSession&&!req.headers().authorization))return route.fulfill({status:401,json:{error:'Invalid credential'}});
if(url.pathname==='/api/datasets')data=[dataset,{...dataset,id:'audit',name:'audit_logs',source:'PostgreSQL / public.audit_logs',record_count:35000}];
else if(url.pathname==='/api/datasets/events')data=dataset;
else if(url.pathname.endsWith('/search')){searchCalls++;searchBody=req.postDataJSON();if(delay)await new Promise(r=>setTimeout(r,delay));data={records:empty?[]:Array.from({length:5},(_,i)=>({data:{id:i,event_type:i===0?'<script>alert(1)</script>':'page_view',country:'IN',is_authenticated:true},object_id:'0',row:i})),truncated:!empty&&!searchBody.cursor,next_cursor:!empty&&!searchBody.cursor?'page-2':null,files_selected:12}}
else if(url.pathname.includes('/records/'))data={id:1,event_type:'page_view'};
else if(url.pathname==='/api/exports'&&req.method()==='POST'){data={id:'export-1'};exports=[{id:'export-1',dataset_id:'events',format:req.postDataJSON().format,status:'READY',row_limit:100000,rows:7,truncated:true,next_cursor:'export-next'}]}
else if(url.pathname==='/api/exports')data=exports;
else if(url.pathname==='/api/downloads')data={url:'http://coldctl.test/download/ticket'};
else if(url.pathname==='/api/admin/catalog/refresh')data={datasets:2};
else return route.fulfill({status:404,json:{error:'Not found'}});
await route.fulfill({json:data});
});
await page.goto('http://coldctl.test');
assert(await page.locator('#nav-datasets').isDisabled());
await page.locator('#sso-login').waitFor({state:'visible'});
await page.locator('#token').fill('wrong');await page.locator('#login-form button').click();await page.waitForFunction(()=>document.querySelector('#status').textContent==='Invalid credential');
await page.locator('#token').fill('test-credential');await page.locator('#login-form button').click();await page.locator('#datasets').waitFor({state:'visible'});
assert.equal(await page.locator('#dataset-rows tr').count(),2);
await page.locator('#dataset-filter').fill('missing');assert(await page.locator('#dataset-empty').isVisible());
await page.locator('#dataset-filter').fill('user_events');assert.equal(await page.locator('#dataset-rows tr').count(),1);
await page.locator('#dataset-rows button').click();await page.locator('#search').waitFor({state:'visible'});
assert.equal(await page.locator('#archive-files').locator(':scope > *').count(),0);
await page.screenshot({path:path.join(__dirname,'../.verification/explorer-desktop.png'),fullPage:true});
await page.locator('#files-details summary').click();await page.waitForFunction(()=>document.querySelector('#archive-files').children.length===50);
await page.locator('#files-next').click();assert.match(await page.locator('#file-page').textContent(),/^51–100/);
await page.locator('#files-details summary').click();
await page.locator('#add-filter').click();await page.locator('.filter select').nth(1).selectOption('IS NULL');assert(await page.locator('.filter input').isDisabled());
await page.locator('.filter select').nth(0).selectOption('event_type');assert(await page.locator('.filter input').isEnabled());
await page.locator('.filter select').nth(0).selectOption('id');await page.locator('.filter select').nth(1).selectOption('BETWEEN');await page.locator('.filter input').fill('[1]');await page.locator('#run-search').click();await page.waitForFunction(()=>document.querySelector('#status').classList.contains('error'));assert.equal(searchCalls,0);
await page.locator('.filter input').fill('[1, 100]');await page.locator('#column-summary').click();await page.locator('#columns input').nth(1).uncheck();await page.locator('#column-summary').click();await page.locator('#run-search').click();await page.waitForFunction(()=>document.querySelector('#result-body').children.length===5);
assert.deepEqual(searchBody.filters,[{column:'id',op:'BETWEEN',values:[1,100]}]);assert.equal(searchBody.columns.length,7);assert.equal(await page.locator('#result-body script').count(),0);
await page.locator('#next-results').click();await page.waitForFunction(()=>document.querySelector('#result-summary').textContent.includes('Page 2'));assert.equal(searchBody.cursor,'page-2');assert(await page.locator('#next-results').isDisabled());
await page.locator('#run-search').click();await page.waitForFunction(()=>document.querySelector('#result-summary').textContent.includes('Page 1'));
await page.locator('#result-body button').first().click();await page.locator('#record-dialog').waitFor({state:'visible'});assert.match(await page.locator('#record-data').textContent(),/page_view/);await page.keyboard.press('Escape');
await page.screenshot({path:path.join(__dirname,'../.verification/explorer-results.png'),fullPage:true});
empty=true;await page.locator('#run-search').click();await page.waitForFunction(()=>document.querySelector('#result-empty').textContent.includes('No matching'));assert.equal(await page.locator('#result-body tr').count(),0);
await page.locator('#clear-filters').click();assert(await page.locator('#filter-hint').isVisible());
await page.locator('#export').click();await page.locator('#downloads').waitFor({state:'visible'});assert.match(await page.locator('#job-list').textContent(),/READY/);assert.match(await page.locator('#job-list').textContent(),/PARTIAL/);assert(await page.getByRole('button',{name:'Export next part'}).isVisible());
await page.locator('#nav-search').click();await page.setViewportSize({width:390,height:844});await page.locator('#column-summary').click();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await page.locator('#column-summary').click();await page.locator('#add-filter').click();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await page.locator('#clear-filters').click();await page.screenshot({path:path.join(__dirname,'../.verification/explorer-mobile.png'),fullPage:true});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
empty=false;delay=500;await page.locator('#run-search').click();await page.locator('#logout').click();await page.waitForTimeout(700);assert(await page.locator('#login').isVisible());assert.equal(await page.locator('#result-body tr').count(),0);assert(await page.locator('#nav-search').isDisabled());
oidcSession=true;delay=0;dataset.objects[0].original_download_allowed=false;dataset.objects[0].stored.provenance={job:'signed-job',exported_at:'2026-10-26T00:00:00Z'};
await page.reload();await page.locator('#datasets').waitFor({state:'visible'});
await page.locator('#dataset-rows button').first().click();await page.locator('#files-details summary').click();
assert.equal(await page.locator('#archive-files > div').first().locator('button').count(),0);
assert.match(await page.locator('#archive-files > div').first().textContent(),/signed-job/);
await Promise.all([page.waitForResponse(r=>new URL(r.url()).pathname==='/auth/logout'),page.locator('#logout').click()]);assert.equal(oidcSession,false);
assert.deepEqual(errors,[]);console.log('PASS: bearer and OIDC session UI, navigation, filtering, column projection, records, exports, restricted original downloads, provenance, mobile layout, and session lock.');
await browser.close();
})().catch(e=>{console.error(e);process.exit(1)});
