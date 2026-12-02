# GitHub Actions lean CI-only profile and local-factory takeover

Status: owner decision 2026-12-02. Enforced by `tests/test_actions_lean_profile.py`.

## Why
- GitHub Actions was disabled for the account on 2026-11-14 and again on 2026-11-26. Each followed days of run volume 2.5-5x the stable ~125-160 runs/day of early November (peak 683 on 2026-11-24).
- GitHub's Additional Product Terms restrict Actions use unrelated to the production, testing, deployment or publication of the software project, and "serverless application" use. The customer data pipeline and uptime monitors are the product's runtime, not its build. (Wording from GitHub docs; confirm against the current terms. The reason GitHub disabled the account has not been stated and is not asserted here.)
- Safety: if Actions is reinstated, scheduled Actions writers would become a SECOND WRITER beside the local factory's guarded, registry-tracked R2 release and could overwrite it with stale data (this repo disabled `r2-data-sync` for the same reason).

## What stays on Actions
CI gates and security scans (`access-governance-gate`, `intel-gateway-regression-gate`, `report-generator-regression-gate`, `gateway-js-sast-gate`, `sast-security-scan`, `r2-finops-regression-gate`, `p0-eicc-premerge-gate`, `frontend-integrity-sync`, `swarm-live-regression-gate`), `sbom-generation`, `repository-integrity-check`, site deploy (`pages-fast-publish`), manual Worker deploy (`deploy-worker`, `post-deploy-validation`), plus customer-operations jobs deliberately NOT migrated yet: `revenue-orchestrator` (payment to provisioning), `automated-backup`, `commercial-customer-ops-certification`, `telegram-revenue`, `lead_autoresponder`, `report-engine`, `weekly-analyst-briefing`, `storage-governance`, `storage-lifecycle-governance`.

## What became manual-only (`workflow_dispatch` only)
Original triggers are kept as comments in each file. Priority = takeover priority for the local factory: P0 core publication, P1 customer-visible data that goes stale until a factory job writes it, P2 internal monitors, - none.

| Priority | Workflow | Former automatic triggers | Role / customer-facing output |
|---|---|---|---|
| P0 | `sentinel-apex.yml` | push(main), cron 17 */4 * * * ; 0 0 1 * * | Intelligence publisher: api/feed.json and the customer API/dashboard objects (the factory's 7-object release replaces it) |
| P1 | `ai-predictions.yml` | cron 30 */6 * * * | Premium AI plane state (predictions, anomaly radar, sector history) published to R2 |
| P1 | `autonomous-guardian.yml` | after 1 workflows, cron 30 0,12 * * * | data/health read by the gateway health handlers (p35) |
| P1 | `dashboard-feeds-sync.yml` | push(main), cron 30 3,9,15,21 * * * | api/v1/intel/ai_summary.json, apex.json, campaigns.json (dashboards; premium manifests are denied when stale) |
| P1 | `detection-engine.yml` | cron 30 */12 * * * | Sigma/YARA/Suricata rules served by the gateway (data/intelligence/detection_rules) |
| P1 | `generate-and-sync.yml` | push(main), cron 0 3,9,15,21 * * * | AI tracker/health/executive brief: api/ai/tracker.json, ai/health.json, executive-brief.json |
| P1 | `genesis-powerhouse.yml` | cron 45 */6 * * * | data/genesis output served via intel-static-proxy; also touches data/stix/feed_manifest.json |
| P1 | `multi-source-intel.yml` | cron 45 1,5,9,13,17,21 * * * | data/stix/feed_manifest.json (read by 7 customer-side files) + source registries |
| P1 | `sla-heartbeat.yml` | cron */10 * * * * | Uptime probe that feeds /api/sla/* (customer-visible SLA data) |
| P1 | `sovereign-platform.yml` | cron 15 */6 * * * | data/sovereign|cortex|nexus|quantum served via intel-static-proxy; also touches intel/feed_manifest.json |
| P1 | `status-monitor.yml` | cron 0 0,8,16 * * * | status.json read by the homepage/status surfaces |
| P1 | `weekly-threat-brief.yml` | cron 30 2 * * 1 | Weekly customer threat brief (R2 + repo) |
| P2 | `bughunter-resilient.yml` | cron 15 */8 * * * | Homepage panel reads data/bughunter; recon-style activity (policy risk on Actions) |
| P2 | `deploy-drift-watchdog.yml` | cron 4,19,34,49 * * * * | Re-dispatches pages-fast-publish when a push failed to trigger the site deploy |
| P2 | `enterprise-alerts.yml` | cron */30 * * * * | Ops alerting (Telegram), P0-P3 |
| P2 | `enterprise-governance.yml` | cron 45 1,3,5,7,9,11,13,15,17,19,21,23 * * *, push(main) | Governance scoring/notifications (internal) |
| P2 | `enterprise-intel-quality.yml` | cron 15 2,6,10,14,18,22 * * * | Quality reports (internal) |
| P2 | `enterprise-observability.yml` | cron 30 2,6,10,14,18,22 * * * | Observability/trust reports. NOTE: soc2_compliance_engine.py cites this workflow as a control - update that evidence |
| P2 | `intel-freshness-guard.yml` | cron 7,37 * * * *, after 13 workflows | Self-heal for a stale public feed (re-dispatched the publisher). Fan-in from 13 workflows removed |
| P2 | `pipeline-staleness-monitor.yml` | cron 0 0,6,12,18 * * * | Staleness checks of critical workflows |
| P2 | `precognition-engine.yml` | cron 0 */8 * * * | Internal predictive signals (data/predictive; no customer-side reader found) |
| P2 | `production-hardening-final.yml` | cron 0 1,7,13,19 * * * | Synthetic engine smoke evidence (no customer-path evidence) |
| P2 | `self-healing.yml` | cron 15 */2 * * * | Known-failure recovery + Telegram alerts |
| P2 | `ui-file-guardian.yml` | push(main), cron 0 */4 * * * | Protects hand-authored UI card files from pipeline overwrite |
| P2 | `zerodayhunter.yml` | cron 45 */6 * * * | Output not traced to a customer surface |
| - | `ai-threat-analyst.yml` | cron 30 */8 * * * | Internal engine chain; no customer-side reader |
| - | `arsenal.yml` | cron 0 6 * * * | Internal engine chain; no customer-side reader |
| - | `convergence.yml` | cron 0 */12 * * * | Internal v36-v39 engine chain (feeds only paused NEXUS); no customer-side reader |
| - | `omnishield.yml` | cron 15 */12 * * * | Internal engine chain; no customer-side reader |
| - | `sentinel-factory.yml` | after 1 workflows | Dormant: waited for a workflow named '...v184.0' that no longer exists; holds R2 credentials |

## Consequences to plan for
1. Until the factory implements the P0/P1 jobs, those outputs update only by manual dispatch. This matches reality while Actions is disabled; it is NOT a fallback.
2. `revenue-orchestrator` still depends on Actions (`repository_dispatch` + daily cron). While Actions is disabled, paid-plan provisioning that depends on it is not running; confirm or give it a factory/Worker-native path.
3. `soc2_compliance_engine.py` cites `enterprise-observability.yml` as a control; update that evidence.
4. Pre-existing defect found while generalising the F4 test: `post-deploy-validation.yml` waits for `deploy-worker` but the workflow is named `deploy-worker v201.0`, so that gate has never fired since the version bump.
5. Measured effect (Nov 17-26 window, 4,478 runs, ~15,900 min): about -52% runs/day (448 to ~214) and -57% minutes. What remains is dominated by PR gates, which scale with PR volume.

## Restoring a workflow
Re-add its commented triggers AND update `MANUAL_ONLY` / `AUTOMATIC_ALLOWED` in `tests/test_actions_lean_profile.py` in a reviewed PR. Never run the local factory and an Actions publisher at the same time.
