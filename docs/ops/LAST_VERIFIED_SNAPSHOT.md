# Last verified intelligence snapshot (P0 R37)

Owner requirement 2026-12-02: while live publication is down the dashboard must not be blank. It must show the last
verified intelligence, clearly labelled stale, while every live route stays fail-closed.

## What ships

| Piece | Where | Behaviour |
|---|---|---|
| Worker module | `workers/intel-gateway/src/last-verified-snapshot.js` | Pure. Decides eligibility with the existing `publicationEnvelope` / `evaluatePublicIntelligence` contract and projects items with the existing anonymous `latest.json` projection (`applyTierGateV2(item,"free")` + `stripPublicLatestPremiumFields`). |
| Route | `GET /api/v1/intel/last-verified.json` (in `index.js`, after the `latest.json` block) | 200 with the last verified publication, or 503 with no items. |
| Page | `last-verified.html` | Mobile-first, `noindex`, DOM `textContent` only, https-only links. Amber STALE banner with the real age; green banner and a link to the dashboard when the live feed is back; red "no verified snapshot" state otherwise. |
| Homepage link | `index.html`, Feed preview box, stale mode only | One link "VIEW LAST VERIFIED PUBLICATION (STALE - REFERENCE ONLY)". Nothing stale enters the metrics, ticker or preview. |
| Registries | `cors-policy.js` PUBLIC list, `config/cors_public_wildcard_allowlist.json`, capability registry, frontend checksums | Required by existing gates. |

## What does not change

Every live route (`/api/feed.json`, `/api/feed`, `/feed.json`, `/api/v1/intel/latest.json`, `/latest.json`,
`/api/v1/intel/top10.json`, `/api/platform/stats`, ...) still returns 503 when the feed is older than 6 hours.
`tests/last-verified-snapshot.test.js` proves this end to end through the real Worker. No auth, billing, KV, D1 or R2 change.

## Safety contract

* Different route, never a live one. Body: `stale: true`, `live_data_available: false`, `snapshot_state: "stale_last_verified"`,
  `X-Sentinel-Freshness: STALE`, `X-Robots-Tag: noindex`.
* Served only when the publication passes the live contract's own integrity checks (valid parseable timestamp, not in the future,
  non-empty, unique ids, count matches) AND `publicTlpJsonVerified` accepts the whole document (any non-`TLP:CLEAR` node anywhere
  blocks the snapshot) AND it is no older than `SNAPSHOT_MAX_AGE_HOURS` (720 h = 30 days). Otherwise 503, `items: []`.
* Identical for every caller (anonymous, PRO key, invalid key): free-tier public projection only. Paid fields never appear.
* At most `SNAPSHOT_MAX_ITEMS` (100) items; `truncated` says when the publication was longer.
* Edge cache capped at 60 s (`X-Sentinel-Edge-Ttl`), so the label flips within a minute of a fresh publication.
* Recovery is automatic: once the live feed is fresh the same route returns `snapshot_state: "current"`, `stale: false`, and the
  page switches to the green "live intelligence restored" banner. Nothing to turn off.

## Deploy (host, explicit owner authorization required: this changes the production Worker)

1. Merge the PR (CI result green). Pages publishes `last-verified.html` and the `index.html` link by itself (`pages-fast-publish`).
2. Deploy the Worker with the same certified host procedure used for the previous Worker release (credentials stay on the host).
   Until the Worker is deployed, the page shows the red "no verified snapshot" state and the homepage link leads to it, which is
   safe and honest, but not yet useful.
3. Verify, read-only:
   ```
   curl -si https://intel.cyberdudebivash.com/api/v1/intel/last-verified.json | head -30
   curl -s  https://intel.cyberdudebivash.com/api/v1/intel/last-verified.json | python -c "import sys,json;d=json.load(sys.stdin);print(d['snapshot_state'],d['stale'],d['generated_at'],d['count'])"
   curl -s -o /dev/null -w '%{http_code}\n' https://intel.cyberdudebivash.com/api/feed.json        # must still be 503 while stale
   ```
   Expected while stale: `stale_last_verified True 2026-11-30T09:39:48Z <=100`, headers `x-sentinel-snapshot: last-verified`,
   `x-sentinel-freshness: STALE`, and `/api/feed.json` still 503.

## Rollback

Revert the Worker to the previous release with the same host procedure (the route disappears; the page falls back to its red
state). The static page and link are inert without the route. No data migration, no schema change.

## Tests

`workers/intel-gateway/src/__tests__/last-verified-snapshot.test.js` (14: contract, bounds, every unhealthy-publication case,
premium-field stripping, caller-identical bytes, edge cache, TLP, methods, recovery) plus the existing
`p0-r36-stale-route-coverage`, `public-latest-premium-boundary`, CORS/zero-trust, capability-registry and frontend-integrity gates.
