// Guarded candidate: legacy PDF objects are not delivery certificates.
// Enable only after an approved artifact certification writer and runtime QA.
const MAX_PDF = 8 * 1024 * 1024;
const HEX = /^[a-f0-9]{64}$/;
const ROUTE = /^\/reports\/pdf\/(intel--[a-f0-9]{16,64})\.pdf$/;
const headers = {"Cache-Control":"private, no-store, max-age=0","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Vary":"Authorization, X-API-Key, X-Sentinel-Key"};
function deny(status, error) {
  return Response.json({error}, {status, headers:{...headers,...(status===405?{Allow:"GET"}:{})}});
}
function stable(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "["+value.map(stable).join(",")+"]";
  return "{"+Object.keys(value).sort().map(k=>JSON.stringify(k)+":"+stable(value[k])).join(",")+"}";
}
async function sha(bytes) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
}
export async function advisoryDigest(item) {
  return sha(new TextEncoder().encode(stable(item)));
}
export async function routeAdvisoryPdf(request, path, env, auth, deps) {
  if (env.ADVISORY_PDF_DELIVERY !== "enabled") return deny(503,"pdf_delivery_not_certified");
  if (request.method !== "GET") return deny(405,"method_not_allowed");
  const id = ROUTE.exec(path)?.[1];
  if (!id) return deny(404,"report_unavailable");
  if (new URL(request.url).searchParams.has("api_key")) return deny(400,"header_auth_required");
  if (auth?.error) return deny(auth.error==="auth_service_unavailable"?503:auth.error==="rate_limited"?429:401,"authorization_unavailable");
  if (!auth?.key || !["Authorization","X-API-Key","X-Sentinel-Key"].some(k=>request.headers.get(k)?.trim())) return deny(401,"authentication_required");
  try {
    if (!deps.allowed(auth)) return deny(403,"pdf_entitlement_required");
    const item = await deps.findItem(id);
    // findItemBySlug has legacy prefix matching. Require the generator's exact id.
    if (!item || item.id!==id || !deps.isPublic(item) || !(Object.hasOwn(item,"tlp")||Object.hasOwn(item,"tlp_label")) || !deps.isReady(item)) return deny(404,"report_unavailable");
    if (item.pdf_url !== path || item.pdf_available !== true) return deny(404,"pdf_not_advertised");
    const bucket = env.INTEL_R2;
    if (!bucket?.get) return deny(503,"pdf_storage_unavailable");
    // Separate publisher-owned receipt; no implicit trust in an existing PDF,
    // user input, magic bytes, or a legacy pdf_available boolean.
    const cert = await bucket.get("reports/pdf-certifications/"+id+".json");
    if (!cert || !Number.isInteger(cert.size)||cert.size<1||cert.size>4096) return deny(503,"pdf_certification_unavailable");
    const raw = await cert.text();
    if (new TextEncoder().encode(raw).length!==cert.size) return deny(503,"pdf_certification_invalid");
    const c = JSON.parse(raw);
    const expires = Date.parse(c.expires_at);
    const now = Date.now();
    if (c.version!==1 || c.approved!==true || c.advisory_id!==id || c.object_key!==path.slice(1) ||
        !HEX.test(c.advisory_sha256)||!HEX.test(c.pdf_sha256)||!Number.isInteger(c.pdf_size)||c.pdf_size<10||c.pdf_size>MAX_PDF||
        !Number.isFinite(expires)||expires<=now||expires>now+86400000||c.advisory_sha256!==await advisoryDigest(item)) return deny(503,"pdf_certification_invalid");
    const obj = await bucket.get(c.object_key);
    if (!obj) return deny(404,"pdf_artifact_missing");
    if (obj.size!==c.pdf_size || obj.httpMetadata?.contentType!=="application/pdf") return deny(503,"pdf_artifact_invalid");
    const bytes = new Uint8Array(await obj.arrayBuffer());
    if (bytes.length!==c.pdf_size || await sha(bytes)!==c.pdf_sha256 ||
        new TextDecoder().decode(bytes.subarray(0,5))!=="%PDF-" ||
        !/%%EOF\s*$/.test(new TextDecoder().decode(bytes.subarray(Math.max(0,bytes.length-1024))))) return deny(503,"pdf_artifact_invalid");
    return new Response(bytes,{status:200,headers:{...headers,"Content-Type":"application/pdf","Content-Disposition":'attachment; filename="'+id+'.pdf"',"Content-Security-Policy":"sandbox; default-src 'none'"}});
  } catch (_) { return deny(503,"pdf_delivery_unavailable"); }
}
