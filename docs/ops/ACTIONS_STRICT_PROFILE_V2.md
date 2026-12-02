# GitHub Actions strict profile v2 (P0 mandate)

**Mandate:** GitHub Actions usage must never approach the account limit again. Actions is CI for building and
testing this project. The customer data pipeline, monitors, payments, marketing and acceptance probes are the
product's *runtime*; they run on the local automation factory and Cloudflare, not on GitHub.

Evidence for the mandate (from `tests/test_actions_lean_profile.py`, owner decision 2026-12-02): Actions was disabled
twice (Nov 14, Nov 26) after run volume rose 3-4x above the ~140/day baseline, and GitHub's Actions terms restrict use
unrelated to building, testing, deploying or publishing the project. As of 2026-12-02 the account banner reads
"GitHub Actions is currently disabled for your account"; the reason is not stated by GitHub and is unconfirmed.

## What this change adds (nothing existing is modified)

| File | Purpose |
|---|---|
| `ops/actions_budget/actions_budget_audit.py` | Read-only static audit: measures the worst-case runs/day the workflow files can generate |
| `config/actions_budget.json` | Per-metric **ceiling** (ratchet: only lowered) and **target** (the mandate) |
| `tests/test_actions_strict_profile.py` | Fails any PR that raises a metric above its ceiling, raises a ceiling, or weakens a target |

```
python3 ops/actions_budget/actions_budget_audit.py                 # exit 0 within ceilings, 1 regression, 2 config error
python3 ops/actions_budget/actions_budget_audit.py --strict-target # exit 3 while any target is unmet (use after migration)
python3 ops/actions_budget/actions_budget_audit.py --json
```

The model is deliberately worst-case: every path filter is assumed to match. It overstates a normal day on purpose;
the mandate is about the limit that must never be crossed.

## Measured state (2026-12-02, main `e6796de57`) vs mandate

Assumed activity: 20 PR commits/day and 6 pushes to `main`/day.

| Metric | Now | Target |
|---|---|---|
| Scheduled runs per day | 8.0 | <= 1 |
| Workflow runs per PR commit | 12 | <= 2 |
| Workflow runs per push to `main` | 15 | <= 2 |
| **Estimated worst-case runs per day** | **338** | **<= 60** |
| Automatic workflows without `concurrency` | 3 (0 after PR 3) | 0 |
| Jobs without `timeout-minutes` | 0 | 0 |
| Jobs with a timeout above 30 min (worst case) | 2 | 0 |
| Non-ubuntu / self-hosted jobs | 0 | 0 |
| Automatic workflows that use secrets | 13 | 0 |
| `workflow_run` / `repository_dispatch` chains | 3 | 0 |
| Scanner / recon workflows with automatic triggers | 0 | 0 |

### After PR 2 (scheduled workflows leave Actions, 2026-12-02)

| Metric | Before | After | Target |
|---|---|---|---|
| Scheduled runs per day | 8.0 | **0.43** (target met) | <= 1 |
| Workflow runs per push to `main` | 15 | 14 | <= 2 |
| Estimated worst-case runs per day | 338 | **324** | <= 60 |
| Jobs with a timeout above 30 min | 2 | 1 (SAST full-history secret scan, 40 min) | 0 |
| Automatic workflows that use secrets | 13 | 6 | 0 |

Per-PR-commit fan-out (12) is unchanged: it is the consolidation in PR 3 that removes most of the remaining 324.
Every removed function is tracked in `docs/ops/ACTIONS_MIGRATION_LEDGER.md`.

At the same activity the mandate gives 1 + 20x2 + 6x2 = 53 runs/day. The 3-4x spike that got Actions disabled
(~420-560/day) sits inside today's 338 worst case, so the exposure is real: every PR commit fans out to 12 gates.

## Ratchet

Ceilings equal today's measurements. They may only go down, in a reviewed PR that also lowers the matching entry in
`LEGACY_CEILINGS` in the test. The targets are pinned in the test (`MANDATE_TARGETS`) and cannot be weakened silently.

## Migration plan (each step is its own reviewed PR; none is in this change)

### PR 2: scheduled workflows leave Actions (proposed, owner approval required per row)

| Workflow | Cadence | What it does | Proposed home |
|---|---|---|---|
| `automated-backup` | daily | encrypted backups, R2/AWS credentials | local factory job. **Gap: it has not run since Actions was disabled (Nov 26)**; verify backup recency first |
| `revenue-orchestrator` | daily + `repository_dispatch` | revenue reporting/audit; paid provisioning is Worker-native (`/api/webhooks/gumroad`) | local factory; retire the dispatch after confirming Gumroad/Stripe do not target GitHub |
| `telegram-revenue` | 2/day + weekly | marketing briefs | local factory or Worker cron |
| `lead_autoresponder` | daily | email via SendGrid | local factory |
| `weekly-analyst-briefing` | weekly | blog briefing | local factory |
| `report-engine` | weekly | premium weekly report | local factory (product decision) |
| `storage-governance` | weekly | artifact pruning, telemetry | local factory |
| `storage-lifecycle-governance` | weekly | cold-archive rotation, commits manifests | local factory |
| `commercial-customer-ops-certification` | daily + push | authenticated production acceptance probes (`ADMIN_SECRET`, one job 35 min) | local factory |
| `sast-security-scan` | daily + PR + push | project security scan | keep, **weekly** schedule, drop the 40 min scheduled timeout |
| `sbom-generation` | weekly | SBOM | keep (project hygiene) |
| `repository-integrity-check` | weekly | repository drift check | keep (project hygiene) |

Result: scheduled runs/day 8.0 -> about 0.43. Converted workflows keep `workflow_dispatch` (deprecation, not deletion).

### PR 3: concurrency on the last three gates + the usage circuit breaker (this change)

* `frontend-integrity-sync`, `revenue-manual-payment-authority-gate` and `sentinel-branding-check` gain workflow-level
  `concurrency` (a newer commit cancels the superseded PR run; a push to `main` is never cancelled). Automatic workflows without
  concurrency: 3 -> **0** (target met).
* New read-only factory job `actions-usage-guard` (`ops/local_factory/actions_usage.py`, builtin `actions_usage`): two `gh api` GETs
  per hour count workflow runs in the last 24 h and the last hour and alert at **50% / 80%** of the daily cap or on an
  **hourly burst**. The cap lives in `config/actions_budget.json` -> `runtime_guard` (single source of truth; the ratchet test only
  lets it get stricter): 150 runs/day, warn at 75, critical at 120, burst at 40/hour. It is **alert-only**: it never disables
  a workflow, never fails (so it cannot park itself) and never reads a secret value. If `gh` is missing, unauthenticated or
  rate-limited it raises one "cannot read run counts" warning instead of guessing.
  Self-disabling workflows at 80% is deliberately NOT included: it needs a write-capable GitHub credential on the host and a live
  test, so it is a separate, owner-approved change. The alert text carries the exact `gh workflow disable` command.
* Enabling on the host: `gh auth status` must succeed as the factory's identity (repository read access is enough), then the
  scheduled-task registration already running the fast lane picks the job up from `config/factory/jobs.json`. Until Actions is
  reinstated the guard reports the historical count or a single "unavailable" warning.

### PR 4: one consolidated CI workflow, day-one allowlist, migration runbook (this change)

* `.github/workflows/ci.yml` is the ONE automatic gate workflow. A router (`ops/ci/route_gates.py`, `config/ci_gates.json`, fail-open) calls the
  nine read-only gates as reusable workflows only when their original path filters match. The gates keep their own files and logic (nothing
  is copied) but lose their `push`/`pull_request` triggers and workflow-level `concurrency` (inside a called workflow `github.workflow` is the
  caller's name, so per-gate groups would collide and cancel each other). Drafts are skipped; `ready_for_review` runs the gates once. `CI result`
  is the single check to require in branch protection.
* Measured: runs per PR commit **12 -> 4**, per push to `main` **14 -> 8**, worst-case runs/day **324 -> 128**. Not yet at the mandate (2 / 2 / 60):
  `frontend-integrity-sync` (it commits to PR branches), `sast-security-scan`, `platform-build-deploy`, and the main-push triggers of
  `pages-fast-publish`, `sbom-generation`, `repository-integrity-check`, `malware-customer-benchmark` remain (PR 5).
* `ops/actions_budget/apply_actions_profile.py` brings a freshly created or transferred repository into the profile on day one (dry-run by
  default; `--apply` disables every automatic workflow not in `automatic_allowlist`). `docs/ops/NEW_REPO_MIGRATION_RUNBOOK.md` is the cutover plan.
* Validation without a GitHub run: `actionlint` is clean on `ci.yml` and every gate, and `tests/test_ci_consolidation.py` asserts the wiring,
  least-privilege permissions, secrets declared where consumed, pinned actions and frozen routing. The first real execution happens on the new
  repository, which is why step 10 of the runbook is a manual run before anything depends on it.
* Facts established from the repository and live responses: the ruleset on `main` requires no status checks and no reviews; the static site is
  GitHub Pages (`gh-pages`, `CNAME`) behind Cloudflare and has not been deployed since 2026-11-26.

### PR 5: the fan-out mandate is met

| Metric (worst case, 20 PR commits + 6 main pushes/day) | Start | Now | Target |
|---|---|---|---|
| Runs per PR commit | 12 | **2** (`ci.yml`, `sast-security-scan`) | <= 2 |
| Runs per push to `main` | 15 | **2** (`ci.yml`, `pages-fast-publish`) | <= 2 |
| Scheduled runs per day | 8.0 | **0.43** | <= 1 |
| Estimated runs per day | 338 | **52.4** | <= 60 |

* `frontend-integrity-sync` and `repository-integrity-check` are now gates of `ci.yml` (11 gates in all). The frontend gate lost its **bot that
  pushed commits onto PR branches** (`contents: write`): it is read-only now and fails with the exact local command
  (`python3 scripts/frontend_integrity.py generate`, then commit `config/frontend_checksums.json`). Its routing also gained the registry, the
  script and its own workflow file, which the original path filter missed.
* Automatic triggers removed (workflows stay runnable by hand): `malware-customer-benchmark` (push; it uses threat-feed credentials, so it is a
  runtime function), `platform-build-deploy` (push/PR), `master-deployment-orchestrator` and `post-deploy-validation` (workflow_run chains
  that never fired because `deploy-worker` is manual-only), the push triggers of `sbom-generation` and `repository-integrity-check`
  (weekly schedule and release remain), and `main` from `sast-security-scan`'s push trigger (every change already ran it as a pull request, and
  the weekly full scan remains; `develop` and `release/**` keep their push scan).
* Allowed to fire automatically on day one: `ci.yml`, `pages-fast-publish`, `sast-security-scan`, `sbom-generation`, `repository-integrity-check`
  (`revenue-orchestrator` keeps only its `repository_dispatch`, disabled on day one until the owner says who dispatches).
* `actions/checkout` and `actions/setup-node` in `sentinel-branding-check` are now pinned to full commit SHAs.
* Still open against the mandate: secrets used by automatic/invoked workflows 3 (target 0: the r2-finops Telegram notifier, Semgrep, revenue-orchestrator),
  `repository_dispatch` chain 1, and one job with a 40 minute worst case (SAST's scheduled full-history secret scan). Also, `pages-fast-publish`
  also fires on a merged pull request in addition to the push (real volume +1 per merge; it is the site deploy, so it is left alone).

### Operating discipline (applies to people and agents)

* Run the gates locally first (`python3 ops/actions_budget/actions_budget_audit.py` and the project test commands).
* One push per PR iteration; open PRs as drafts; do not push while a run is pending.
* No secrets in automatic workflows; no scanner/recon workflows on GitHub runners; no bots that push commits.

## Moving the repository (owner decision 2026-12-02; after this profile is met and the platform is hardened)

**Planned transfer:** `CYBERDUDEBIVASH-ECOSYSTEM/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` -> the new account `cdbsentinelapex`.
Order is fixed: (1) pipeline workflows meet this profile, (2) platform hardened end to end, (3) transfer. Nothing moves before then.

Cautions (owner's decision stands; these are the risks to manage):

1. GitHub's terms limit each person to one free personal account, and a second one created while the first is restricted
   may be read as evasion. An Organization is the lower-risk destination; if the personal account is kept, tell GitHub
   Support (ticket #5062066) what is being done and ask for the actual reason Actions was disabled.
2. Transfer with Actions disabled on the destination repository, then enable only the consolidated CI workflow.
3. Soak for 7 days and compare measured runs/day with this model before any cutover.

Transfer inventory measured on `main` 2026-12-02 (repository path strings that will need review; GitHub redirects old
URLs after a transfer, but redirects are not a contract and break if the old name is ever reused):

| Reference | Files |
|---|---|
| `CYBERDUDEBIVASH-ECOSYSTEM/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` (current path) | 2 |
| `cyberdudebivash/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` (an older owner name, already stale) | 66 (mostly docs, dashboard, workers, scripts, ops) |
| `raw.githubusercontent.com/<owner>/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` | 14 |
| `<owner>.github.io/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` | 5 |

Also outside the repository: the local host's pinned scripts and QA checkout origin (re-pin and re-certify), Cloudflare
Pages/Worker deploy settings that point at the repository, webhooks, GitHub App installations, branch protection and
required-check names, Dependabot/CodeQL settings, and the Worker's freshness-guard constant (dormant). Repository secrets
must be re-entered on the destination only if a workflow needs them; the strict profile's target is zero secrets in CI.

## Rollback

This change adds three files and modifies none. Revert the PR to remove it.
