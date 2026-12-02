import test from "node:test";
import assert from "node:assert/strict";
import {routeAdvisoryPdf,advisoryDigest} from "../advisory-pdf-delivery.js";
const id="intel--"+"a".repeat(24),path="/reports/pdf/"+id+".pdf";
const bytes=new TextEncoder().encode("%PDF-1.7\nfixture\n%%EOF\n");
const sha=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
async function fixture() {
 const item={id,tlp:"TLP:CLEAR",pdf_url:path,pdf_available:true};
 const c={version:1,approved:true,advisory_id:id,object_key:path.slice(1),advisory_sha256:await advisoryDigest(item),pdf_sha256:sha,pdf_size:bytes.length,expires_at:new Date(Date.now()+3600000).toISOString()};
 let reads=[];
 const env={ADVISORY_PDF_DELIVERY:"enabled",INTEL_R2:{get:async k=>{reads.push(k);if(k.endsWith(".json")){const s=JSON.stringify(c);return {size:new TextEncoder().encode(s).length,text:async()=>s}}return {size:bytes.length,httpMetadata:{contentType:"application/pdf"},arrayBuffer:async()=>bytes.buffer}}}};
 const auth={key:"fixture",tier:"PRO"};
 const deps={allowed:a=>a.tier==="PRO",findItem:async()=>item,isPublic:i=>i.tlp==="TLP:CLEAR",isReady:()=>true};
 return {env,auth,deps,c,item,reads,call:(p=path,method="GET",h={"X-API-Key":"fixture"})=>routeAdvisoryPdf(new Request("https://example.test"+p,{method,headers:h}),p.split("?")[0],env,auth,deps)};
}
for(const [name,mutate,status,n] of [
 ["disabled",f=>f.env.ADVISORY_PDF_DELIVERY="",503,0],
 ["anonymous",f=>f.auth.key=null,401,0],
 ["free",f=>f.auth.tier="FREE",403,0],
 ["revoked",f=>f.auth.error="token_revoked",401,0],
 ["prefix mismatch",f=>f.item.id=id.slice(0,-1),404,0],
 ["restricted",f=>f.item.tlp="TLP:AMBER",404,0],
 ["rejected",f=>f.deps.isReady=()=>false,404,0],
 ["unadvertised",f=>f.item.pdf_available=false,404,0],
 ["expired",f=>f.c.expires_at="2020-01-01T00:00:00Z",503,1],
 ["wrong object",f=>f.c.object_key="other",503,1],
 ["item drift",f=>f.item.title="changed",503,1],
 ["digest mismatch",f=>f.c.pdf_sha256="0".repeat(64),503,2],
 ["oversize",f=>f.c.pdf_size=9*1024*1024,503,1],
 ["valid",()=>{},200,2]
]) test(name,async()=>{const f=await fixture();mutate(f);const r=await f.call();assert.equal(r.status,status);assert.match(r.headers.get("Cache-Control"),/private, no-store/);assert.equal(f.reads.length,n);if(status===200){assert.equal(r.headers.get("Content-Type"),"application/pdf");assert.deepEqual(new Uint8Array(await r.arrayBuffer()),bytes)}});
test("method denied",async()=>{const f=await fixture();assert.equal((await f.call(path,"POST")).status,405);assert.equal(f.reads.length,0)});
test("query credentials denied",async()=>{const f=await fixture();assert.equal((await f.call(path+"?api_key=fixture")).status,400);assert.equal(f.reads.length,0)});
test("no header",async()=>{const f=await fixture();assert.equal((await f.call(path,"GET",{})).status,401);assert.equal(f.reads.length,0)});
