import assert from "node:assert/strict";
import { test, after } from "node:test";
import worker from "../index.js";
import {
  buildLastVerifiedSnapshot, SNAPSHOT_MAX_AGE_HOURS, SNAPSHOT_MAX_ITEMS, SNAPSHOT_ROUTE, SNAPSHOT_STATES, SNAPSHOT_EDGE_TTL_SECONDS,
} from "../last-verified-snapshot.js";
import { PUBLIC_LATEST_PREMIUM_FIELDS } from "../public-latest-premium-boundary.js";

// P0 R37: the last verified publication, labelled STALE, on its own route. The live routes (R36) must keep failing closed.

const NOW = Date.parse("2026-12-04T00:00:00Z");
const HOUR = 3600_000;
const iso = (t) => new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");
const realNow = Date.now;
after(() => { Date.now = realNow; });

function item(n, extra = {}) {
  return {
    id: `CVE-2026-${String(10000 + n)}`, title: `Advisory ${n}`, severity: n % 2 ? "HIGH" : "CRITICAL", tlp: "TLP:CLEAR",
    source: "unit-test", description: "synthetic advisory body ".repeat(4), ...extra,
  };
}
const doc = (n = 5, ageHours = 80, over = {}) => {
  const items = Array.from({ length: n }, (_, i) => item(i));
  return { schema_version: "1.0", generated_at: iso(NOW - ageHours * HOUR), count: n, items, ...over };
};
const snap = (feed, opts = {}) => buildLastVerifiedSnapshot(feed, { nowMs: NOW, tlpVerified: true, ...opts });

// ------------------------------------------------------------------------------------------------ unit: the contract
test("a valid but expired publication is served as STALE reference data, never as live", () => {
  const r = snap(doc(5, 80));
  assert.equal(r.status, 200);
  assert.equal(r.body.snapshot, true);
  assert.equal(r.body.snapshot_state, SNAPSHOT_STATES.STALE);
  assert.equal(r.body.stale, true);
  assert.equal(r.body.live_data_available, false);
  assert.equal(r.body.freshness_status, "STALE");
  assert.equal(r.body.age_seconds, 80 * 3600);
  assert.equal(r.body.live_max_age_seconds, 6 * 3600);
  assert.match(r.body.notice, /^STALE - NOT CURRENT INTELLIGENCE\./);
  assert.match(r.body.notice, /3 days ago/);
  assert.match(r.body.notice, /must not be used as current threat intelligence/);
  assert.equal(r.headers["X-Sentinel-Freshness"], "STALE");
  assert.equal(r.headers["X-Sentinel-Snapshot"], "last-verified");
  assert.equal(r.headers["X-Robots-Tag"], "noindex, nofollow");
  assert.equal(r.headers["X-Sentinel-Edge-Ttl"], String(SNAPSHOT_EDGE_TTL_SECONDS));
  assert.match(r.headers["Cache-Control"], /^public, max-age=60/);
  assert.equal(r.body.count, 5);
  assert.equal(r.body.items.length, 5);
  assert.equal(r.body.generated_at, doc(5, 80).generated_at);
});

test("a fresh publication is labelled CURRENT and is not marked stale", () => {
  const r = snap(doc(3, 1));
  assert.equal(r.status, 200);
  assert.equal(r.body.snapshot_state, SNAPSHOT_STATES.CURRENT);
  assert.equal(r.body.stale, false);
  assert.equal(r.body.live_data_available, true);
  assert.equal(r.headers["X-Sentinel-Freshness"], "FRESH");
  assert.equal(r.headers["X-Robots-Tag"], undefined);
});

test("the age ceiling is exact: at the limit it is served, one second past it is refused with no items", () => {
  const atLimit = snap(doc(2, 0, { generated_at: iso(NOW - SNAPSHOT_MAX_AGE_HOURS * HOUR) }));
  assert.equal(atLimit.status, 200);
  const past = snap(doc(2, 0, { generated_at: iso(NOW - SNAPSHOT_MAX_AGE_HOURS * HOUR - 1000) }));
  assert.equal(past.status, 503);
  assert.equal(past.body.reason, "snapshot_expired");
  assert.deepEqual(past.body.items, []);
  assert.equal(past.body.count, 0);
  assert.equal(past.body.live_data_available, false);
  assert.match(past.headers["Cache-Control"], /no-store/);
});

test("output is bounded and says so", () => {
  const r = snap(doc(SNAPSHOT_MAX_ITEMS + 40, 80));
  assert.equal(r.body.items.length, SNAPSHOT_MAX_ITEMS);
  assert.equal(r.body.count, SNAPSHOT_MAX_ITEMS);
  assert.equal(r.body.total_in_publication, SNAPSHOT_MAX_ITEMS + 40);
  assert.equal(r.body.truncated, true);
  assert.equal(snap(doc(5, 80)).body.truncated, false);
});

test("anything the live contract calls unhealthy is never shown, however recent", () => {
  const bad = {
    "null feed": null,
    "no items array": { generated_at: iso(NOW - HOUR), items: "x" },
    "empty publication": doc(0, 80),
    "missing timestamp": (() => { const d = doc(3, 80); delete d.generated_at; return d; })(),
    "invalid timestamp": doc(3, 80, { generated_at: "yesterday" }),
    "future timestamp": doc(3, 0, { generated_at: iso(NOW + 5 * HOUR) }),
    "duplicate ids": (() => { const d = doc(3, 80); d.items[1].id = d.items[0].id; return d; })(),
    "item without an id": (() => { const d = doc(3, 80); delete d.items[2].id; return d; })(),
    "count mismatch": doc(3, 80, { count: 99 }),
  };
  for (const [name, feed] of Object.entries(bad)) {
    const r = snap(feed);
    assert.equal(r.status, 503, name);
    assert.deepEqual(r.body.items, [], name);
    assert.equal(r.body.snapshot, false, name);
    assert.equal(r.body.live_data_available, false, name);
  }
});

test("an unverified public classification is refused even when the timestamp is perfect", () => {
  for (const flag of [false, undefined, "true", 1, null]) {
    const r = buildLastVerifiedSnapshot(doc(3, 80), { nowMs: NOW, tlpVerified: flag });
    assert.equal(r.status, 503);
    assert.equal(r.body.reason, "public_classification_unverified");
    assert.deepEqual(r.body.items, []);
  }
});

test("premium fields never appear and the input document is not mutated", () => {
  const poisoned = doc(3, 80);
  for (const field of PUBLIC_LATEST_PREMIUM_FIELDS) poisoned.items[0][field] = `secret-${field}`;
  const before = JSON.stringify(poisoned);
  const r = snap(poisoned);
  assert.equal(r.status, 200);
  const out = JSON.stringify(r.body);
  for (const field of PUBLIC_LATEST_PREMIUM_FIELDS) {
    assert.equal(Object.hasOwn(r.body.items[0], field), false, field);
    assert.equal(out.includes(`secret-${field}`), false, field);
  }
  assert.equal(JSON.stringify(poisoned), before);
});

// ------------------------------------------------------------------------------------------------ end to end: the real Worker
const KEY = "api/v1/intel/latest.json";
const PRO_KEY = "cdb_pro_test_snapshot0123456789abcdef0123";
function fakeKV(initial = {}) {
  const m = new Map(Object.entries(initial));
  return {
    get: async (k, o) => { const v = m.get(k); if (v === undefined) return null; return o === "json" || (o && o.type === "json") ? JSON.parse(v) : v; },
    put: async (k, v) => { m.set(k, v); }, delete: async (k) => { m.delete(k); }, list: async () => ({ keys: [], list_complete: true }),
  };
}
let ip = 0;
function gateway(stored) {
  const puts = [];
  const text = stored === null ? null : typeof stored === "string" ? stored : JSON.stringify(stored);
  const env = {
    INTEL_R2: { get: async (k) => (k === KEY && text !== null ? { etag: "e1", text: async () => text } : null) },
    RATE_LIMIT_KV: fakeKV(), SECURITY_HUB_KV: fakeKV(), ANALYTICS_KV: fakeKV(), REVENUE_CRM_KV: fakeKV(),
    API_KEYS_KV: fakeKV({ [PRO_KEY]: JSON.stringify({ tier: "PRO", customer_id: "cust_snapshot", status: "active" }) }),
    CDB_JWT_SECRET: "jwt-test", ADMIN_SECRET: "admin-test",
  };
  globalThis.caches = { default: { match: async () => undefined, put: async (req, res) => { puts.push(res); } } };
  const waits = []; const ctx = { waitUntil: (p) => waits.push(p) };
  const call = async (path, { method = "GET", headers = {} } = {}) => {
    ip++;
    Date.now = () => NOW;
    const res = await worker.fetch(new Request(`https://intel.cyberdudebivash.com${path}`, { method, headers: { "cf-connecting-ip": `198.18.${(ip >> 8) & 255}.${ip & 255}`, ...headers } }), env, ctx);
    await Promise.allSettled(waits);
    return { status: res.status, text: await res.text(), headers: res.headers, puts };
  };
  return { call, puts };
}

test("[e2e] while the feed is stale every live route still returns 503, and the snapshot serves labelled data", async () => {
  const stored = doc(5, 80);
  const g = gateway(stored);
  for (const live of ["/api/feed.json", "/api/feed", "/feed.json", "/api/v1/intel/latest.json", "/latest.json"]) {
    const r = await g.call(live);
    assert.equal(r.status, 503, live);
    const body = JSON.parse(r.text);
    assert.equal(body.live_data_available, false, live);
    assert.deepEqual(body.items, [], live);
  }
  const r = await g.call(SNAPSHOT_ROUTE);
  assert.equal(r.status, 200);
  const body = JSON.parse(r.text);
  assert.equal(body.snapshot_state, "stale_last_verified");
  assert.equal(body.live_data_available, false);
  assert.equal(body.items.length, 5);
  assert.equal(r.headers.get("x-sentinel-freshness"), "STALE");
  assert.equal(r.headers.get("x-sentinel-snapshot"), "last-verified");
  assert.equal(r.headers.get("x-sentinel-edge-ttl"), null, "the edge-ttl control header must not leave the Worker");
  assert.equal(r.headers.get("access-control-allow-origin"), "*");
});

test("[e2e] the response is identical for every caller: anonymous, PRO key, and a bogus key", async () => {
  const stored = doc(6, 80);
  stored.items[0].apex_ai = { paid: "secret-apex" };
  stored.items[0].report_url = "https://example.invalid/paid-report";
  const g = gateway(stored);
  const anon = await g.call(SNAPSHOT_ROUTE);
  const pro = await g.call(SNAPSHOT_ROUTE, { headers: { "X-API-Key": PRO_KEY } });
  const bogus = await g.call(SNAPSHOT_ROUTE, { headers: { "X-API-Key": "not-a-key" } });
  assert.equal(anon.status, 200);
  assert.equal(anon.text, pro.text);
  assert.equal(anon.text, bogus.text);
  assert.equal(anon.text.includes("secret-apex"), false);
  assert.equal(anon.text.includes("paid-report"), false);
});

test("[e2e] only a 200 is edge cached, for at most 60 s, and never a refusal", async () => {
  const ok = gateway(doc(4, 80));
  await ok.call(SNAPSHOT_ROUTE);
  assert.equal(ok.puts.length, 1);
  assert.match(ok.puts[0].headers.get("cache-control"), /^public, max-age=60$/);
  const refused = gateway(doc(4, SNAPSHOT_MAX_AGE_HOURS + 5));
  const r = await refused.call(SNAPSHOT_ROUTE);
  assert.equal(r.status, 503);
  assert.equal(refused.puts.length, 0);
});

test("[e2e] an item that is not TLP:CLEAR anywhere in the publication blocks the whole snapshot", async () => {
  const stored = doc(5, 80);
  stored.items[3].tlp = "TLP:AMBER";
  const r = await gateway(stored).call(SNAPSHOT_ROUTE);
  assert.equal(r.status, 503);
  const body = JSON.parse(r.text);
  assert.equal(body.reason, "public_classification_unverified");
  assert.deepEqual(body.items, []);
});

test("[e2e] missing, unreadable and over-age stored feeds yield 503 with no items", async () => {
  for (const stored of [null, "{ not json", doc(3, SNAPSHOT_MAX_AGE_HOURS + 1), doc(0, 80)]) {
    const r = await gateway(stored).call(SNAPSHOT_ROUTE);
    assert.equal(r.status, 503);
    const body = JSON.parse(r.text);
    assert.deepEqual(body.items ?? [], []);
  }
});

test("[e2e] only GET and HEAD are served", async () => {
  const g = gateway(doc(3, 80));
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    const r = await g.call(SNAPSHOT_ROUTE, { method });
    assert.ok(r.status === 405 || r.status === 404 || r.status === 401 || r.status === 403, `${method} -> ${r.status}`);
    assert.notEqual(r.status, 200, method);
  }
});

test("[e2e] when the feed becomes fresh the live route serves again and the snapshot says CURRENT", async () => {
  const g = gateway(doc(5, 1));
  const live = await g.call("/api/feed.json");
  assert.equal(live.status, 200);
  const r = await g.call(SNAPSHOT_ROUTE);
  const body = JSON.parse(r.text);
  assert.equal(body.snapshot_state, "current");
  assert.equal(body.stale, false);
});
