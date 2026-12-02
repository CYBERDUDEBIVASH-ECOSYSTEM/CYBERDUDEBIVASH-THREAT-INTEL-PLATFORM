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
| Automatic workflows without `concurrency` | 3 | 0 |
| Jobs without `timeout-minutes` | 0 | 0 |
| Jobs with a timeout above 30 min (worst case) | 2 | 0 |
| Non-ubuntu / self-hosted jobs | 0 | 0 |
| Automatic workflows that use secrets | 13 | 0 |
| `workflow_run` / `repository_dispatch` chains | 3 | 0 |
| Scanner / recon workflows with automatic triggers | 0 | 0 |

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

### PR 3: consolidate the 12 PR gates

One required CI workflow with changed-path logic inside it (instead of 12 workflows each with its own trigger),
`concurrency` with `cancel-in-progress`, short timeouts, skipped draft PRs. Target: <= 2 runs per PR commit and per
push to `main`. This changes required-check names, so it ships with the new repository's branch protection.

### PR 4: usage circuit breaker (local factory job)

Read-only hourly count of workflow runs through the API; alert at 50% of the daily cap and disable the non-essential
workflows itself at 80%, before GitHub does. Designed for after reinstatement; it never reads or stores a secret value.

### Operating discipline (applies to people and agents)

* Run the gates locally first (`python3 ops/actions_budget/actions_budget_audit.py` and the project test commands).
* One push per PR iteration; open PRs as drafts; do not push while a run is pending.
* No secrets in automatic workflows; no scanner/recon workflows on GitHub runners; no bots that push commits.

## Moving the repository (after this profile is met and the platform is hardened)

1. Prefer an Organization over a second personal account (GitHub's terms limit each person to one free personal
   account; a second account created while the first is restricted may be read as evasion).
2. Import with Actions disabled, then enable only the consolidated CI workflow.
3. Soak for 7 days and compare measured runs/day with this model before any cutover.
4. The local host pins the current repository path; changing it needs re-pinning and re-certification (a planned change,
   not part of the outage fix).

## Rollback

This change adds three files and modifies none. Revert the PR to remove it.
