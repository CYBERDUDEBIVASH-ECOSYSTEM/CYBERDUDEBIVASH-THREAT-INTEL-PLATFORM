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

## Deploy (owner GO required: this changes the production Worker)

Production runs `aa3672542356937a4d000813de01caedf5c28ab9` (27 Nov, a local build; see `/api/health/live`). The release path is the
manual, SHA-bound `deploy-worker.yml` (`docs/P0_GATEWAY_MANUAL_EXACT_SHA_RELEASE_20261103.md`): it deploys **all of `main`**, not just
this change. Since the running build, `main` + this PR add exactly three Worker changes:

| Change | Customer-visible effect |
|---|---|
| `#1134` private credential delivery (`enforcePrivateDelivery`) | Credential-bearing and `/api/admin`, `/api/auth` responses are forced `private, no-store`; CDN/surrogate cache headers are stripped. No contract change. |
| `#1139` guarded PDF route (`/reports/pdf/<id>.pdf`) | **Fail-closed: every PDF request returns 503 `pdf_delivery_not_certified` until `ADVISORY_PDF_DELIVERY=enabled` and a publisher-owned certification exists.** Anonymous PDFs are already 404 today. Authenticated paid PDF downloads that work now will stop. Owner decision required before deploy. |
| This PR (R37) | `GET /api/v1/intel/last-verified.json` (new route, nothing else changes). |

Steps:

1. Merge the PR (`CI result` green). `pages-fast-publish` publishes `last-verified.html` and the `index.html` link by itself.
2. Confirm the repo secrets the workflow reads exist (names only, values are never shown): `gh secret list --repo cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM`
   must list `CF_API_TOKEN` and `CF_ACCOUNT_ID`. If missing, set them on the host with `gh secret set <NAME> --repo ...` (interactive prompt; never paste a token into chat).
3. Dispatch once, with the exact merged `main` SHA (40 characters, never shortened):
   ```
   $N='cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
   $SHA=(git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM ls-remote origin refs/heads/main).Split("`t")[0]
   gh workflow run deploy-worker.yml --repo $N --ref main -f approved_commit_sha=$SHA
   ```
   The workflow re-runs its gates, verifies `$SHA` is still `main` HEAD immediately before the single production write, and fails the
   release unless `/api/health/live` reports `deploy_commit_sha == $SHA`. It is `cancel-in-progress: false`; do not start a second copy.
4. Verify, read-only:
   ```
   curl -s https://intel.cyberdudebivash.com/api/health/live          # deploy_commit_sha must equal $SHA
   curl -si https://intel.cyberdudebivash.com/api/v1/intel/last-verified.json | head -30
   curl -s  https://intel.cyberdudebivash.com/api/v1/intel/last-verified.json | python -c "import sys,json;d=json.load(sys.stdin);print(d['snapshot_state'],d['stale'],d['generated_at'],d['count'])"
   curl -s -o /dev/null -w '%{http_code}\n' https://intel.cyberdudebivash.com/api/feed.json        # must still be 503 while stale
   ```
   Expected while stale: `stale_last_verified True 2026-11-30T09:39:48Z <=100`, headers `x-sentinel-snapshot: last-verified`,
   `x-sentinel-freshness: STALE`, and `/api/feed.json` still 503. Until the Worker is deployed the page shows its red "no verified
   snapshot" state, which is safe and honest but not yet useful.

## Rollback

Redeploy the previous reviewed SHA (`aa3672542356937a4d000813de01caedf5c28ab9` is the last known-good build) through the same
`deploy-worker.yml` dispatch (or revert the PR on `main` and dispatch the new SHA). The route disappears; the page falls back to its red
state; the static page and link are inert without the route. No data migration, no schema change.

## Tests

`workers/intel-gateway/src/__tests__/last-verified-snapshot.test.js` (14: contract, bounds, every unhealthy-publication case,
premium-field stripping, caller-identical bytes, edge cache, TLP, methods, recovery) plus the existing
`p0-r36-stale-route-coverage`, `public-latest-premium-boundary`, CORS/zero-trust, capability-registry and frontend-integrity gates.
