# Actions -> local factory migration ledger (strict profile v2, PR 2)

Owner approved the migration table on 2026-12-02. This ledger makes sure no function is lost silently.

**Important:** GitHub Actions has been disabled for the account since 2026-11-26, so every function below has
**not been running since then** regardless of this change. Removing the schedule from the workflow file changes no
production behaviour today; it prevents the run volume from returning when Actions is reinstated. Each function now needs
a home on the local automation factory (`ops/local_factory`, `config/factory/jobs.json`) before it runs again. Until a
job exists, the workflow remains runnable by hand (`workflow_dispatch`) once Actions is available.

Secret and variable **names** only are listed; values stay in the host vault and are never copied into the repository.

## P0 call-outs

1. **Backups are not running.** `automated-backup` also runs `scripts/backup_kv_to_r2.py` (Workers KV, which holds customer
   API keys and entitlements) and `scripts/backup_r2.py`. Neither has run since Nov 26. The repository-state backup
   (`agent/backup/backup_engine.py`: `data/stix`, `data/archive`, `data/orgs`, `data/tenants`, `data/security`, audit log)
   is the lesser part; KV and R2 are the ones that matter for disaster recovery. A scoped, read-only R2/KV credential is
   needed on the host (owner action in the Cloudflare dashboard) before a local backup job can be built.
   The exact least-privilege permission list is in `docs/ops/CLOUDFLARE_BACKUP_CREDENTIALS.md`.
2. **`revenue-orchestrator` keeps its `repository_dispatch` trigger** (`gumroad_purchase`, `stripe_subscription_update`)
   until the owner confirms that nothing (Gumroad ping, Stripe relay) posts to GitHub's dispatch API. Paid provisioning is
   Worker-native (`POST /api/webhooks/gumroad` -> `provisionApiKey`), so Gumroad sales do not depend on this workflow.
   Its schedule is removed. The remaining dispatch trigger is the only reason it still counts as an automatic workflow.

## Ledger

| Entry | Workflow | Removed trigger | What it ran | Secrets (names) | Proposed local job | Needs before it can run |
|---|---|---|---|---|---|---|
| automated-backup | `automated-backup.yml` | daily `0 1 * * *` | `agent.backup.backup_engine --full`, `cloudflare_metered_backup_guard.py`, `backup_kv_to_r2.py`, `backup_r2.py`, `r2_lifecycle_manager.py --verify` | `CDB_BACKUP_ENCRYPTION_KEY`, `CDB_BACKUP_R2_*`, `CF_R2_*`, `AWS_*`, `CF_API_TOKEN`, `CDB_CF_ACCOUNT_ATTESTATION_JSON` | `backup-daily` | scoped read-only credential; encryption key custody; the metered-backup approval (`CDB_CF_METERED_BACKUP_APPROVED`) and a FinOps check |
| revenue-orchestrator | `revenue-orchestrator.yml` | daily `0 0 * * *` | `agent.revenue_analytics --generate-mrr-report`, `agent.subscription_manager --webhook-event` | `CDB_JWT_SECRET`, `CF_ACCOUNT_ID`, `CF_API_TOKEN` | `revenue-report-daily` (report only) | decision on the dispatch trigger (above); reporting only, provisioning stays in the Worker |
| telegram-revenue | `telegram-revenue.yml` | daily `0 8`, weekly Mon `0 6`, daily `0 10` | `scripts/telegram_revenue_bot.py` (daily brief, weekly digest, P1 alert check) | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHANNEL_ID`, `TELEGRAM_ALERT_CHAT_ID` | `telegram-brief` | bot token on the host; do not post stale intelligence while the feed is stale |
| lead-autoresponder | `lead_autoresponder.yml` | daily `0 8` | `agent.lead_autoresponder` | `GUMROAD_ACCESS_TOKEN`, `SENDGRID_API_KEY`, `SENDER_EMAIL` | `lead-autoresponder` | SendGrid/Gumroad tokens on the host; send-rate cap |
| weekly-analyst-briefing | `weekly-analyst-briefing.yml` | weekly Mon `0 8` | `generate_weekly_briefing.py`, `run_weekly_ai_predictions.py`, TLP public-boundary check, blog publish | `BLOG_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `REFRESH_TOKEN`, `GH_TOKEN`, `NVD_API_KEY`, `CDB_JWT_SECRET` | `weekly-briefing` | Blogger OAuth on the host; **publishes publicly, so the TLP boundary check must stay** |
| report-engine | `report-engine.yml` | weekly Mon `0 6` | `agent.v52_report_engine.engine` (premium weekly report) | `CDB_JWT_SECRET` | `weekly-report` | product decision: customer-facing report; depends on a fresh feed |
| storage-governance | `storage-governance.yml` | weekly Mon `0 3` | `storage_governance.py`, `enterprise_telemetry.py`, anomaly alert | `TELEGRAM_OPS_BOT_TOKEN`, `TELEGRAM_OPS_CHAT_ID` | `storage-governance-weekly` | dry-run first; it can prune, so keep `execute` owner-gated |
| storage-lifecycle-governance | `storage-lifecycle-governance.yml` | weekly Sun `0 2` | `cold_archive_automation.py` (HOT/WARM/COLD/PURGE rotation, commits manifests) | `GITHUB_TOKEN` | `archive-rotation-weekly` | it commits manifests to git, so the host job needs a deliberate commit path or a non-git manifest store |
| commercial-customer-ops-certification | `commercial-customer-ops-certification.yml` | daily `17 2` and push to `main` (path-filtered) | entitlement/contract/public-claims gates and authenticated production acceptance probes | `ADMIN_SECRET`, `CDB_WATCHDOG_SINK_*` | `customer-ops-acceptance` | one job ran 35 min; probes belong to runtime monitoring, not CI. Static checks stay runnable locally |

## Added in PR 5 (strict profile v2)

| Entry | Workflow | Removed trigger | Replacement |
|---|---|---|---|
| malware-customer-benchmark | `malware-customer-benchmark.yml` | push to `main` (request file or benchmark code changed) | run by hand (`workflow_dispatch`) after a request changes; it uses threat-feed credentials, so a local factory job is the long-term home. **Owner: confirm you do not rely on it running automatically** |
| frontend-integrity-sync (bot commit) | `frontend-integrity-sync.yml` | the `sync-on-pr` job that pushed a regenerated registry onto PR branches | author runs `python3 scripts/frontend_integrity.py generate` and commits `config/frontend_checksums.json`; the read-only gate fails with that instruction |
| platform-build-deploy | `platform-build-deploy.yml` | push and pull_request on `platform/**` | run by hand; disabled on day one by the owner |
| master-deployment-orchestrator, post-deploy-validation | same names | `workflow_run` on `deploy-worker` (which is manual-only, so they never fired) | run by hand |

## Unchanged by design

* `sast-security-scan`: daily -> **weekly** (Mondays 02:00 UTC), still runs on pull requests and pushes to `main`. Its scheduled
  full-history secret scan keeps a 40 minute worst-case timeout (the one remaining job above the 30 minute cap); shortening it
  would change what the security scan covers, so it needs its own review.
* `sbom-generation`, `repository-integrity-check`: weekly project hygiene, kept.

## Rollback

Each converted workflow keeps `workflow_dispatch` and a header comment naming the removed trigger. To restore one, revert the
header and re-add the trigger from this ledger. Doing that raises the run budget, which the ratchet test will reject unless
the ceiling is raised in the same reviewed PR (it must not be).
