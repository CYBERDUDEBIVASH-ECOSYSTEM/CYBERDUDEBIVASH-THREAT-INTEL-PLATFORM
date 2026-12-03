#!/usr/bin/env node
/**
 * Cyber Watchdog negative controls (mutation proof).
 *
 * For each control, copies the relevant tree to a temp directory, applies ONE
 * deliberate defect, runs the named test files there, and requires them to
 * FAIL. A control whose mutation leaves the tests green means that property is
 * not actually covered, and this script exits 1. The working tree is never
 * modified.
 *
 *   node workers/intel-gateway/scripts/watchdog-negative-controls.mjs
 */
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../../..");
const COPY = [
  "workers/intel-gateway/src",
  "workers/intel-gateway/package.json",
  "workers/intel-gateway/wrangler.toml",
  "deploy/cyber-watchdog",
  "config/commercial-contract.json",
  "config/public_freshness_contract.json",
  "config/ai-threat-feed-catalog.json",
  "index.html",
  // index.html's extracted assets + the reader the tests use (2026-09-26)
  "css/homepage-design-system.css",
  "js/homepage-dashboard-engine.js",
  "scripts/homepage_source.py",
  "dashboard.html",
  "cyber-watchdog.html",
  "css/apex-design-tokens.css",
  "js/apex-status-model.js",
  "js/card_renderer.js",
  "docs/CYBER_WATCHDOG_P3.md",
  "workers/revenue-engine/src",
  "MSSP_PARTNER_PROGRAM.md",
  "mssp.html",
  "docs/MSSP_TENANT_IDENTITY_V185.md",
];
const T = (f) => "workers/intel-gateway/src/__tests__/" + f;

const CONTROLS = [
  {
    id: "expired_cached_feed_bypasses_publication_guard",
    file: "workers/intel-gateway/src/index.js",
    find: "if (cached && (!LIVE_FEED_CACHE_PATHS.has(pathname) || await cachedLiveFeedIsPublishable(cached, pathname))) return withRequestId(cached, requestId);",
    replace: "if (cached) return withRequestId(cached, requestId);",
    tests: [T("watchdog-e2e.test.js")],
  },
  {
    id: "dns_validation_disabled",
    file: "workers/intel-gateway/src/watchdog-webhook.js",
    find: "    if (!c.allowed) return { ok: false, error: \"forbidden_address\", retryable: false, reason: c.reason };\n  }\n  return { ok: true, addresses",
    replace: "    if (false) return null;\n  }\n  return { ok: true, addresses",
    tests: [T("watchdog-webhook.test.js"), T("watchdog-e2e.test.js")],
  },
  {
    id: "webhook_hmac_removed",
    file: "workers/intel-gateway/src/watchdog-webhook.js",
    find: "[h.signature]: WEBHOOK_CONTRACT.signature_scheme + \"=\" + sig,",
    replace: "[h.signature]: WEBHOOK_CONTRACT.signature_scheme + \"=\" + \"0\".repeat(64),",
    tests: [T("watchdog-webhook.test.js"), T("watchdog-e2e.test.js")],
  },
  {
    id: "dedupe_disabled",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  const seen = index.get(k);\n  if (!seen) return false;",
    replace: "  const seen = index.get(k);\n  return false;",
    tests: [T("watchdog-e2e.test.js"), T("cyber-watchdog.test.js")],
  },
  {
    id: "tenant_membership_check_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  if (!managed || !managed.includes(tenant)) return { error: FORBIDDEN };",
    replace: "",
    tests: [T("watchdog-e2e.test.js")],
  },
  {
    id: "freshness_gate_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    serve_live: freshness_status === \"FRESH\",",
    replace: "    serve_live: true,",
    tests: [T("watchdog-e2e.test.js"), T("cyber-watchdog.test.js")],
  },
  {
    id: "store_freshness_recheck_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "if (op.publication?.freshness_status !== \"FRESH\" || !Array.isArray(op.items)) {",
    replace: "if (!Array.isArray(op.items)) {",
    tests: [T("watchdog-scheduler.test.js")],
  },
  {
    id: "pro_destination_permitted",
    file: "workers/intel-gateway/src/watchdog-policy.js",
    find: "    watches: 25, brief_items: 50, poller: true, events: true,\n    webhooks: 0,",
    replace: "    watches: 25, brief_items: 50, poller: true, events: true,\n    webhooks: 3,",
    tests: [T("watchdog-e2e.test.js"), T("cyber-watchdog.test.js"), T("watchdog-policy.test.js")],
  },
  {
    id: "session_scope_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  return have.includes(need) ? null : { status: 403, body: { error: \"insufficient_scope\", required_scope: need } };",
    replace: "  return null;",
    tests: [T("watchdog-e2e.test.js")],
  },
  {
    id: "session_audience_not_enforced",
    file: "workers/intel-gateway/src/index.js",
    find: "if (auth.aud === WATCHDOG_SESSION_POLICY.audience && !path.startsWith(\"/api/watchdog\") && !aiFeedSessionRead) {",
    replace: "if (false) {",
    tests: [T("watchdog-e2e.test.js"), T("ai-threat-feed.test.js")],
  },
  {
    id: "scheduler_bound_removed",
    file: "workers/intel-gateway/src/watchdog-policy.js",
    find: "  max_subjects_per_run: 25,",
    replace: "  max_subjects_per_run: 100000,",
    tests: [T("watchdog-scheduler.test.js")],
  },
  {
    id: "retry_bound_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "} else if (r.outcome === \"retry\" && d.attempts < DELIVERY_POLICY.max_attempts) {",
    replace: "} else if (r.outcome === \"retry\") {",
    tests: [T("watchdog-webhook.test.js")],
  },
  {
    id: "redirects_followed",
    file: "workers/intel-gateway/src/watchdog-policy.js",
    find: "  redirect: \"manual\",",
    replace: "  redirect: \"follow\",",
    tests: [T("cyber-watchdog.test.js")],
  },
  {
    id: "unverified_destination_receives",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  return (destinations || []).filter((d) => destinationState(d) === \"active\");",
    replace: "  return (destinations || []).filter((d) => destinationState(d) !== \"disabled\");",
    tests: [T("watchdog-e2e.test.js"), T("cyber-watchdog.test.js")],
  },
  {
    id: "watchdog_price_mirror_reintroduced",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  const row = RAZORPAY_TIER_PRICES[tierId];",
    replace: "  const row = { PRO: { monthly: 410000, usd_monthly: 49 }, ENTERPRISE: { monthly: 4160000, usd_monthly: 499 }, MSSP: { monthly: 8330000, usd_monthly: 999 } }[tierId];",
    tests: [T("watchdog-policy.test.js")],
  },
  {
    id: "v3_verified_persisted_in_v2_readable_ledger",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    ledger: { ...rest, destinations: all.filter((d) => !isSignedV3(d)) },",
    replace: "    ledger: { ...rest, destinations: all },",
    tests: [T("watchdog-rollback-compat.test.js"), T("watchdog-rollback-matrix.test.js")],
  },
  {
    id: "v3_accepts_unsigned_v2_destination",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  if (!isSignedV3(d)) return \"disabled\";\n  return d.state || \"pending\";",
    replace: "  if (!d) return \"disabled\";\n  return d.state || \"active\";",
    tests: [T("watchdog-rollback-compat.test.js")],
  },
  {
    // Both suppression layers of the safe rollback target restored to v2.
    id: "safe_rollback_suppression_removed",
    edits: [
      {
        file: "deploy/cyber-watchdog/safe-rollback/overlay/workers/intel-gateway/src/cyber-watchdog.js",
        find: "      // SAFE ROLLBACK: the v2 webhook delivery loop is removed.\n",
        replace: "      if (quota.webhooks && evaluated.inserted.length && (got.result.destinations || []).length && req.fetchImpl) {\n        for (const event of evaluated.inserted) {\n          for (const dest of got.result.destinations) {\n            const sent = await deliverWebhook(dest.url, buildWebhookPayload(event), req.fetchImpl);\n            await ledger(req, { type: \"record_delivery\", delivery: { event_id: event.id, destination_id: dest.id, status: sent.status, http_status: sent.http_status } });\n          }\n        }\n      }\n",
      },
      {
        file: "deploy/cyber-watchdog/safe-rollback/overlay/workers/intel-gateway/src/cyber-watchdog.js",
        find: "  return { status: \"suppressed_safe_rollback\", http_status: null };",
        replace: "  try { const res = await _fetchImpl(_url, { method: \"POST\", body: JSON.stringify(_payload) }); return { status: res.ok ? \"delivered\" : \"failed\", http_status: res.status }; } catch { return { status: \"failed\", http_status: null }; }",
      },
    ],
    tests: [T("watchdog-rollback-matrix.test.js")],
  },
  {
    id: "safe_rollback_delivery_loop_restored_only",
    file: "deploy/cyber-watchdog/safe-rollback/overlay/workers/intel-gateway/src/cyber-watchdog.js",
    find: "      // SAFE ROLLBACK: the v2 webhook delivery loop is removed.\n",
    replace: "      if (quota.webhooks && evaluated.inserted.length && (got.result.destinations || []).length && req.fetchImpl) {\n        for (const event of evaluated.inserted) {\n          for (const dest of got.result.destinations) {\n            const sent = await deliverWebhook(dest.url, buildWebhookPayload(event), req.fetchImpl);\n            await ledger(req, { type: \"record_delivery\", delivery: { event_id: event.id, destination_id: dest.id, status: sent.status, http_status: sent.http_status } });\n          }\n        }\n      }\n",
    tests: [T("watchdog-safe-rollback-artifact.test.js")],
  },
  {
    id: "early_v3_read_migrate_removed",
    file: "workers/intel-gateway/src/watchdog-ledger.js",
    find: "    if (migrate && (out.readOnly || out.error)) {",
    replace: "    if (false) {",
    tests: [T("watchdog-rollback-matrix.test.js")],
  },
  {
    id: "early_v3_rows_not_migrated",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    d && !d.delivery_protocol && typeof d.secret === \"string\" && d.secret.startsWith(\"whsec_\")",
    replace: "    false",
    tests: [T("watchdog-rollback-compat.test.js"), T("watchdog-rollback-matrix.test.js")],
  },
  {
    id: "kill_switch_default_open",
    file: "workers/intel-gateway/src/watchdog-policy.js",
    find: "  return !!env && env[WEBHOOK_DELIVERY_FLAG] === \"true\";",
    replace: "  return !env || env[WEBHOOK_DELIVERY_FLAG] !== \"false\";",
    tests: [T("watchdog-rollback-compat.test.js"), T("watchdog-rollback-matrix.test.js")],
  },
  {
    id: "homepage_missing_state_is_live",
    // Code moved from index.html to its extracted engine (2026-09-26).
    file: "js/homepage-dashboard-engine.js",
    find: "if (state === 'fresh' && tsOk && ageOk) return { text: 'LIVE', color: '#10b981' };",
    replace: "if (state !== 'stale') return { text: 'LIVE', color: '#10b981' };",
    tests: [T("publication-truth.test.js")],
  },
  {
    id: "feed_json_stale_reported_fresh",
    file: "workers/intel-gateway/src/freshness-contract.js",
    find: "  if (evaluation.intelligence && evaluation.intelligence.status === STATES.STALE) return \"STALE\";",
    replace: "  if (evaluation.intelligence && evaluation.intelligence.status === STATES.STALE) return \"FRESH\";",
    tests: [T("publication-truth.test.js"), T("watchdog-e2e.test.js")],
  },
  {
    // A paid feed is edge-cacheable only if BOTH layers fail: the feed handler's own header AND the global
    // enforcePrivateDelivery() layer that forces every credential-bearing response to `private, no-store`
    // (credential-response cache isolation). Mutating the handler alone is masked by the global layer, which is
    // defence in depth working as designed, so the control removes both to model the real regression.
    id: "paid_feed_edge_cached",
    edits: [
      { file: "workers/intel-gateway/src/index.js", find: "      ? { ...feedTruth.headers, \"Cache-Control\": \"private, no-store\" }", replace: "      ? { ...feedTruth.headers, \"Cache-Control\": \"public, max-age=120\" }" },
      { file: "workers/intel-gateway/src/index.js", find: "  if (explicitPrivate || !directives.includes(\"no-store\") || directives.some(value =>", replace: "  if (false) if (explicitPrivate || !directives.includes(\"no-store\") || directives.some(value =>" },
    ],
    tests: [T("watchdog-e2e.test.js")],
  },
  // ---- MSSP tenant self-service (mssp-tenants.js) ----
  {
    id: "paid_mssp_key_provisioned_unrestricted",
    file: "workers/intel-gateway/src/index.js",
    find: "    ...(validTier === \"MSSP\" && managedTenants === undefined ? { managed_tenants: [], tenant_auth_version: TENANT_AUTH_VERSION } : {}),",
    replace: "    ...(false ? {} : {}),",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "admin_mssp_key_created_unrestricted",
    file: "workers/intel-gateway/src/index.js",
    find: "      ...(tier === \"MSSP\" && managed_tenants === undefined ? { managed_tenants: [], tenant_auth_version: TENANT_AUTH_VERSION } : {}),",
    replace: "      ...(false ? {} : {}),",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "tenant_owner_or_fields_taken_from_body",
    edits: [
      { file: "workers/intel-gateway/src/mssp-tenants.js", find: "      const owned = OWNER_FIELDS.find((f) => Object.prototype.hasOwnProperty.call(body, f));", replace: "      const owned = null;" },
      { file: "workers/intel-gateway/src/mssp-tenants.js", find: "      const unknown = Object.keys(body).find((k) => !ALLOWED_CREATE_FIELDS.has(k));", replace: "      const unknown = null;" },
    ],
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "pro_key_can_create_tenants",
    file: "workers/intel-gateway/src/mssp-tenants.js",
    find: "  if (auth.tier !== \"MSSP\") {",
    replace: "  if (auth.tier === \"FREE\") {",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "customer_a_reads_customer_b_tenants",
    edits: [
      { file: "workers/intel-gateway/src/index.js", find: "      const stub = ns.get(ns.idFromName(TENANT_DO_PREFIX + owner));", replace: "      const stub = ns.get(ns.idFromName(TENANT_DO_PREFIX + \"shared\"));" },
      { file: "workers/intel-gateway/src/mssp-tenants.js", find: "  if (state.owner !== owner) return { error: \"not_found\", status: 404 };", replace: "  if (false) return null;" },
    ],
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "tenant_revoke_not_enforced",
    file: "workers/intel-gateway/src/mssp-tenants.js",
    find: "  return (state?.tenants || []).filter((t) => t.status === \"active\").map((t) => t.id);",
    replace: "  return (state?.tenants || []).map((t) => t.id);",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "membership_store_failure_fails_open",
    edits: [
      { file: "workers/intel-gateway/src/index.js", find: "  let ids = [];\n  try {\n    const store = msspMembership(env, auth.sub);", replace: "  let ids = null;\n  try {\n    const store = msspMembership(env, auth.sub);" },
      { file: "workers/intel-gateway/src/index.js", find: "  } catch (_) { ids = []; }\n  return { ...auth, managed_tenants: ids };", replace: "  } catch (_) { ids = null; }\n  return { ...auth, managed_tenants: ids };" },
    ],
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "watchdog_ignores_self_service_membership",
    file: "workers/intel-gateway/src/index.js",
    find: "    const watchdogAuth = (requestSelectsTenant(path, request.headers, url.searchParams, auth) || (path === \"/api/watchdog/session\" && method === \"POST\"))\n      ? await resolveMsspMembership(env, auth) : auth;",
    replace: "    const watchdogAuth = auth;",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "scheduler_keeps_revoked_tenant",
    file: "workers/intel-gateway/src/index.js",
    find: "          if (out.result.initialized && !out.result.active) return { denied: true };",
    replace: "",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "gateway_rotation_loses_self_service_tenants",
    file: "workers/intel-gateway/src/index.js",
    find: "      existing.tenant_auth_version === TENANT_AUTH_VERSION ? TENANT_AUTH_VERSION : undefined\n    );",
    replace: "      undefined\n    );",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "gateway_rotation_widens_legacy_or_corrupt",
    file: "workers/intel-gateway/src/index.js",
    find: "      existing.managed_tenants === undefined ? null : (Array.isArray(existing.managed_tenants) ? existing.managed_tenants : []),",
    replace: "      Array.isArray(existing.managed_tenants) ? existing.managed_tenants : undefined,",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "revenue_engine_rotation_loses_tenants",
    file: "workers/revenue-engine/src/index.js",
    find: "      ...gatewayTenantFields(cust.tier, previous),",
    replace: "      ...gatewayTenantFields(cust.tier, null),",
    tests: ["../revenue-engine/src/__tests__/mssp-tenant-fields.test.js"],
  },
  {
    id: "razorpay_verify_mssp_parity_broken",
    file: "workers/intel-gateway/src/index.js",
    // Re-anchored 2026-10-02: the cycle now comes from the Order
    // (legacy-order-authority.js); same mutation, same test.
    find: "    order_id: razorpay_order_id, payment_id: razorpay_payment_id,\n  }, authority.billing);",
    replace: "    order_id: razorpay_order_id, payment_id: razorpay_payment_id,\n  }, authority.billing, null);",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "gumroad_mssp_parity_broken",
    file: "workers/intel-gateway/src/index.js",
    // Re-anchored 2026-10-02: the call is now the retry-safe key reuse
    // fallback (one key per sale); same mutation, same test.
    find: "      sale_id, product_id, product_name, price, variants, subscription_id,\n    }, billingCycle);",
    replace: "      sale_id, product_id, product_name, price, variants, subscription_id,\n    }, billingCycle, null);",
    tests: [T("mssp-tenants.test.js")],
  },
  {
    id: "priority_missing_evidence_scored_zero",
    file: "workers/intel-gateway/src/watchdog-priority.js",
    find: "  if (!coreKnown.length) {",
    replace: "  if (false) {",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "priority_kev_floor_removed",
    file: "workers/intel-gateway/src/watchdog-priority.js",
    find: "  if (kev === true) floor(\"HIGH\", \"kev_listed\");",
    replace: "",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "triage_acknowledged_not_synced",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    acknowledged: status !== \"NEW\",",
    replace: "    acknowledged: true,",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "triage_status_validation_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    if (!TRIAGE_STATUSES.includes(status)) return { error: \"invalid_status\"",
    replace: "    if (false) return { error: \"invalid_status\"",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "triage_status_scope_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  [\"/api/watchdog/events/status\", [\"POST\"], WATCHDOG_SCOPES.EVENTS_ACK],",
    replace: "",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "inbox_priority_filter_ignored",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    if (query.priority && !query.priority.includes(eventPriority(e).band)) return false;",
    replace: "",
    tests: [T("watchdog-command-center.test.js")],
  },
  // Expired intelligence must never return through a nested fallback or live rows.
  {
    id: "expired_items_leak_into_nested_fallback",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    return { status: 503, body: { ...degradedBody(pub), tier, last_authoritative: null } };",
    replace: "    return { status: 503, body: { ...degradedBody(pub), tier, last_authoritative: { live: false, items: validItems(feed) } } };",
    tests: [T("cyber-watchdog.test.js")],
  },
  {
    id: "stale_items_leak_into_live_items_field",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    return { status: 503, body: { ...degradedBody(pub), tier, last_authoritative: null } };",
    replace: "    return { status: 503, body: { ...degradedBody(pub), tier, items: validItems(feed), last_authoritative: null } };",
    tests: [T("cyber-watchdog.test.js")],
  },
  {
    id: "stale_inbox_claims_evaluated",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "        evaluated: !readOnly && !evaluated.skipped,",
    replace: "        evaluated: !readOnly,",
    tests: [T("cyber-watchdog.test.js")],
  },
  {
    id: "detail_serves_stale_feed_item",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    let currentContext = null;\n    if (pub.serve_live) {",
    replace: "    let currentContext = null;\n    if (true) {",
    tests: [T("watchdog-command-center.test.js")],
  },
  {
    id: "epss_read_as_probability_not_percent",
    file: "workers/intel-gateway/src/watchdog-priority.js",
    find: "  if (n === null || n < 0 || n > 100) return null;\n  return Math.round(n * 10000) / 1000000;",
    replace: "  if (n === null || n < 0 || n > 1) return null;\n  return n;",
    tests: [T("watchdog-epss-scale.test.js")],
  },
  {
    id: "min_epss_compared_to_raw_percent",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "{ const p = epssProbability(item); add(\"epss\", p !== null && p >= criteria.min_epss); }",
    replace: "add(\"epss\", Number(item.epss_score) >= criteria.min_epss);",
    tests: [T("watchdog-epss-scale.test.js")],
  },
  {
    id: "kev_string_ignored",
    file: "workers/intel-gateway/src/watchdog-priority.js",
    find: "  if (w === \"NO\" || w === \"FALSE\") return false;",
    replace: "",
    tests: [T("watchdog-epss-scale.test.js")],
  },
  {
    id: "relevance_rewrites_upstream_severity",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    severity: clean(String(item.severity || \"\"), 24) || null,\n    source: clean(String(item.source || \"\"), 80) || null,\n    title: clean(String(item.title || \"\"), 240),\n    lens: hit.lenses,",
    replace: "    severity: relevance.level === \"MENTIONED\" ? \"CRITICAL\" : clean(String(item.severity || \"\"), 24) || null,\n    source: clean(String(item.source || \"\"), 80) || null,\n    title: clean(String(item.title || \"\"), 240),\n    lens: hit.lenses,",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "relevance_label_claims_vulnerable",
    file: "workers/intel-gateway/src/watchdog-relevance.js",
    find: "  MATCHED: \"Matches your exposure profile\",",
    replace: "  MATCHED: \"You are vulnerable\",",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "tenant_profile_isolation_removed",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  req.ledgerKey = ledgerKeyFor(req.auth.sub, t.tenant);",
    replace: "  req.ledgerKey = ledgerKeyFor(req.auth.sub, path === \"/api/watchdog/profile\" ? null : t.tenant);",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "history_recomputed_with_current_profile",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "    events: (state.events || []).map(publicEvent),",
    replace: "    events: (state.events || []).map((e) => ({ ...publicEvent(e), relevance: { ...computeRelevance(e.evidence && e.evidence.item ? e.evidence.item : {}, state.profile), label: \"\" } })),",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "priority_version_dropped_from_snapshot",
    file: "workers/intel-gateway/src/watchdog-relevance.js",
    find: "      priority: s(priorityVersion, 32),",
    replace: "      priority: null,",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "snapshot_bounds_removed",
    file: "workers/intel-gateway/src/watchdog-relevance.js",
    find: "      hits: (watchHits || []).slice(0, 8).map(",
    replace: "      hits: (watchHits || []).slice(0, 1000).map(",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "definition_and_becomes_or",
    file: "workers/intel-gateway/src/watchdog-definition.js",
    find: "  const matched = def.logic === \"OR\" ? checks.some(Boolean) : checks.every(Boolean);",
    replace: "  const matched = checks.some(Boolean);",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "unsupported_field_silently_accepted",
    file: "workers/intel-gateway/src/watchdog-definition.js",
    find: "    if (FORBIDDEN_KEYS.has(k) || !TOP_LEVEL_KEYS.has(k)) return fail(\"unsupported_field\"",
    replace: "    if (false) return fail(\"unsupported_field\"",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "product_match_broadened_to_substring",
    file: "workers/intel-gateway/src/watchdog-definition.js",
    find: "    const v = c.products.find((x) => containsTokens(kp, tokens(x)));",
    replace: "    const v = c.products.find((x) => normText(kevProduct).includes(normText(x)));",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "preview_creates_durable_event",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  const ratio = scanned.length ? matched / scanned.length : 0;",
    replace: "  await ledger(req, { type: \"append_events\", events: evaluateWatches([watch], scanned.map(projectItem), pub.feed_generated_at, req.now, \"request\", profile) });\n  const ratio = scanned.length ? matched / scanned.length : 0;",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "preview_registers_scheduler_subject",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  await metricsHook(req, { product_previews: 1 });",
    replace: "  await metricsHook(req, { product_previews: 1 });\n  await registerHook(req, { enabled_watches: 1 });",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "r2_list_introduced_on_preview",
    file: "workers/intel-gateway/src/index.js",
    find: "    const feed = needsFeed ? await r2Get(env, LATEST_JSON_KEY) : null;",
    replace: "    if (path === \"/api/watchdog/watches/preview\") await env.INTEL_R2.list({ prefix: \"api/v1/intel/\" });\n    const feed = needsFeed ? await r2Get(env, LATEST_JSON_KEY) : null;",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "pro_watch_quota_changed",
    file: "workers/intel-gateway/src/watchdog-policy.js",
    find: "    watches: 25, brief_items: 50,",
    replace: "    watches: 30, brief_items: 50,",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  {
    id: "v2_watch_readable_by_pre_v2_code",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "        criteria: {}, v2_criteria: def.definition.criteria, enabled: def.definition.enabled, created_at: now, updated_at: now,",
    replace: "        criteria: def.definition.criteria, v2_criteria: def.definition.criteria, enabled: def.definition.enabled, created_at: now, updated_at: now,",
    tests: [T("watchdog-exposure-relevance.test.js")],
  },
  // ---- SENTINEL APEX UI system (watchdog-apex-ui.test.js) ----
  {
    id: "ui_fresh_led_semantics_removed",
    file: "css/apex-design-tokens.css",
    find: ".ax-led[data-state=\"ok\"], .ax-led[data-state=\"fresh\"], .ax-led[data-state=\"active\"]",
    replace: ".ax-led[data-state=\"ok\"], .ax-led[data-state=\"active\"]",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_unknown_state_rendered_healthy",
    file: "js/apex-status-model.js",
    find: "return { state: 'unknown', label: 'Intelligence status unknown' };",
    replace: "return { state: 'fresh', label: 'Intelligence fresh' };",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_hardcoded_plan_price",
    file: "cyber-watchdog.html",
    find: "<div id=\"plancurrent\"></div>",
    replace: "<div id=\"plancurrent\"></div><p>Enterprise from $499/mo</p>",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_paid_upgrade_bar_rendered",
    file: "index.html",
    find: "if (tier === 'PRO' || tier === 'ENTERPRISE' || tier === 'MSSP') {",
    replace: "if (tier === 'MSSP') {",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_html_escaping_removed",
    file: "cyber-watchdog.html",
    find: "el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));",
    replace: "if (kid instanceof Node) el.appendChild(kid); else el.insertAdjacentHTML('beforeend', String(kid));",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_mobile_overflow_containment_removed",
    file: "css/apex-design-tokens.css",
    find: ".ax-table-wrap { overflow: auto; max-width: 100%;",
    replace: ".ax-table-wrap {",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_keyboard_focus_style_removed",
    file: "css/apex-design-tokens.css",
    find: ".ax-app :focus-visible, .ax-focusable:focus-visible { outline: none; box-shadow: var(--ax-focus);",
    replace: ".ax-app :focus-visible, .ax-focusable:focus-visible { outline: none;",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_soc2_certified_claim_added",
    file: "cyber-watchdog.html",
    find: "ISO 27001 / SOC 2: aligned, not certified.",
    replace: "ISO 27001 / SOC 2: aligned, not certified. SOC 2 Certified platform.",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_fake_metric_added",
    file: "index.html",
    find: "<dd id=\"acs-count\"><span class=\"ax-na\">CHECKING</span></dd>",
    replace: "<dd id=\"acs-count\">1,284</dd>",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_homepage_feed_title_unescaped",
    // Code moved from index.html to its extracted engine (2026-09-26).
    file: "js/homepage-dashboard-engine.js",
    find: "overflow:hidden;\">'+_tt((item.title||'Unknown').substring(0,110))+'</div>",
    replace: "overflow:hidden;\">'+(item.title||'Unknown').substring(0,110)+'</div>",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ui_card_source_link_scheme_unchecked",
    file: "js/card_renderer.js",
    find: "<a href=\"${esc(sourceHref)}\"",
    replace: "<a href=\"${esc(item.source_url)}\"",
    tests: [T("watchdog-apex-ui.test.js")],
  },
  {
    id: "ai_feed_stale_served_live",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "    if (!pub.serve_live) {\n      const body = { ...degraded(pub), tier, last_authoritative: null };",
    replace: "    if (false) {\n      const body = { ...degraded(pub), tier, last_authoritative: null };",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_free_sees_details",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  if (!f.details) return { ...base, locked: true, checkout: AI_FEED_CHECKOUT.PRO };\n",
    replace: "",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_pro_sees_timeline",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  if (!f.timeline) return { ...paid, timeline_locked: true, checkout: AI_FEED_CHECKOUT.ENTERPRISE };\n",
    replace: "",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_hub_source_url_unchecked",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  if (!source_url) return { ok: false, error: \"source_url_required\" };\n",
    replace: "",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_feed_item_source_unchecked",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  if (!source_url || !id) return null;",
    replace: "  if (!id) return null;",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_ingest_operator_unchecked",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "    if (!req.isOperator) return { status: 403, body: { error: \"operator_required\" } };\n",
    replace: "",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_amber_shown_to_free",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  const visible = f.amber ? merged : merged.filter((i) => i.tlp !== \"AMBER\");",
    replace: "  const visible = merged;",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_item_view_ungated",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "    if (!AI_FEED_FEATURES[tier].item_view) {",
    replace: "    if (false) {",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_cancelled_keeps_tier",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  const tier = effectiveTier(req.auth);",
    replace: "  const tier = AI_FEED_FEATURES[String(req.auth?.tier || \"\").toUpperCase()] ? String(req.auth.tier).toUpperCase() : \"FREE\";",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_price_literal",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  const usd = \"$\" + p.usd_monthly;",
    replace: "  const usd = p.usd_monthly === 0 ? \"$0\" : \"$\" + p.usd_monthly;",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_router_operator_bypass",
    file: "workers/intel-gateway/src/index.js",
    find: "      isOperator: path === \"/api/ai-feed/ingest\" && isWatchdogOperator(request, env),",
    replace: "      isOperator: path === \"/api/ai-feed/ingest\",",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_session_audience_not_extended",
    file: "workers/intel-gateway/src/index.js",
    find: "&& !path.startsWith(\"/api/watchdog\") && !aiFeedSessionRead) {",
    replace: "&& !path.startsWith(\"/api/watchdog\")) {",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    id: "ai_feed_duplicate_source_articles",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "    if (seen.has(it.id) || (key && sources.has(key))) return;",
    replace: "    if (seen.has(it.id)) return;",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    // Production 2026-09-28: feed order hid every CRITICAL / KEV item below the free cap.
    id: "brief_reverts_to_feed_order",
    file: "workers/intel-gateway/src/cyber-watchdog.js",
    find: "  const sort = BRIEF_SORTS.includes(opts.sort) ? opts.sort : \"priority\";",
    replace: "  const sort = BRIEF_SORTS.includes(opts.sort) ? opts.sort : \"feed\";",
    tests: [T("cyber-watchdog.test.js")],
  },
  {
    // Production 2026-09-28: pip:khoj advisory missed because package tags were ignored.
    id: "ai_feed_ignores_package_tags",
    file: "workers/intel-gateway/src/ai-threat-feed.js",
    find: "  return [...AI_TERMS.filter(([, re]) => re.test(blob)).map(([term]) => term), ...aiPackagesFor(item)];",
    replace: "  return AI_TERMS.filter(([, re]) => re.test(blob)).map(([term]) => term);",
    tests: [T("ai-threat-feed.test.js")],
  },
  {
    // Story grouping: a bare vendor name ("Citrix") must never merge two threats.
    id: "stories_merge_on_bare_vendor",
    file: "workers/intel-gateway/src/watchdog-stories.js",
    find: "  return w.length >= 2 ? w : null; // a bare vendor name is too broad to identify a story",
    replace: "  return w.length ? w : null;",
    tests: [T("watchdog-stories.test.js")],
  },
  {
    // Story grouping: title evidence needs two specific shared words beyond the product.
    id: "stories_merge_on_product_alone",
    file: "workers/intel-gateway/src/watchdog-stories.js",
    find: "    if (extra.length < 2) return null;",
    replace: "",
    tests: [T("watchdog-stories.test.js")],
  },
  {
    // CSV export: a hostile advisory title must not become a spreadsheet formula.
    id: "report_csv_formula_injection",
    file: "workers/intel-gateway/src/premium-reports.js",
    find: "  if (/^[=+\\-@\\t\\r]/.test(t)) t = \"'\" + t;",
    replace: "",
    tests: [T("premium-reports.test.js")],
  },
  {
    // A report must never be generated (stored, counted) from an unreadable or expired feed.
    id: "report_generated_without_fresh_feed",
    file: "workers/intel-gateway/src/premium-reports.js",
    find: "  if (!pub.serve_live) {",
    replace: "  if (false) {",
    tests: [T("premium-reports.test.js")],
  },
  {
    // Print-ready report: stored values must be HTML-escaped (no markup injection into a page customers print).
    id: "report_print_unescaped",
    file: "workers/intel-gateway/src/premium-reports.js",
    find: "  return String(v).replace(/&/g, \"&amp;\").replace(/</g, \"&lt;\").replace(/>/g, \"&gt;\").replace(/\"/g, \"&quot;\").replace(/'/g, \"&#39;\");",
    replace: "  return String(v);",
    tests: [T("premium-reports.test.js")],
  },
  {
    // Retention purge: only rpt_<16 hex>.json report keys may ever be deleted.
    id: "report_purge_deletes_any_key",
    file: "workers/intel-gateway/src/premium-reports.js",
    find: "        if (!REPORT_KEY_RE.test(obj.key)) continue;",
    replace: "",
    tests: [T("premium-reports.test.js")],
  },
  {
    // Retention: an expired report must not be served.
    id: "report_served_after_expiry",
    file: "workers/intel-gateway/src/premium-reports.js",
    find: "        if (reportExpired(obj.customMetadata?.generated_at, obj.uploaded, Date.now())) {",
    replace: "        if (false) {",
    tests: [T("premium-reports.test.js")],
  },
];

function runTests(root, files) {
  const r = spawnSync(process.execPath, ["--test", ...files], { cwd: path.join(root, "workers/intel-gateway"), encoding: "utf8", env: { ...process.env, NODE_NO_WARNINGS: "1" } });
  const fail = /# fail (\d+)/.exec(r.stdout || "");
  return { code: r.status, failed: fail ? Number(fail[1]) : null };
}

function stage() {
  const root = mkdtempSync(path.join(tmpdir(), "wd-neg-"));
  for (const rel of COPY) {
    const dst = path.join(root, rel);
    mkdirSync(path.dirname(dst), { recursive: true });
    cpSync(path.join(REPO, rel), dst, { recursive: true });
  }
  return root;
}

const rel = (f) => f.replace(/^workers\/intel-gateway\//, "");
const results = [];
const baselineRoot = stage();
const allTests = [...new Set(CONTROLS.flatMap((c) => c.tests))].map(rel);
const baseline = runTests(baselineRoot, allTests);
rmSync(baselineRoot, { recursive: true, force: true });
if (baseline.code !== 0) {
  console.log(JSON.stringify({ result: "BASELINE_NOT_GREEN", baseline }, null, 2));
  process.exit(1);
}
for (const c of CONTROLS) {
  const root = stage();
  try {
    // A control is one edit ({file, find, replace}) or several ({edits: [...]})
    // that together remove one protection.
    const edits = c.edits || [{ file: c.file, find: c.find, replace: c.replace }];
    let missing = false;
    for (const e of edits) {
      const target = path.join(root, e.file);
      const src = readFileSync(target, "utf8");
      if (!src.includes(e.find)) { missing = true; break; }
      writeFileSync(target, src.replace(e.find, e.replace));
    }
    if (missing) {
      results.push({ id: c.id, status: "MUTATION_ANCHOR_MISSING" });
      continue;
    }
    const r = runTests(root, c.tests.map(rel));
    results.push({ id: c.id, status: r.code !== 0 ? "CAUGHT" : "NOT_CAUGHT", failing_tests: r.failed });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
const bad = results.filter((r) => r.status !== "CAUGHT");
console.log(JSON.stringify({ baseline: "green", controls: results.length, caught: results.length - bad.length, results }, null, 2));
process.exit(bad.length ? 1 : 0);
