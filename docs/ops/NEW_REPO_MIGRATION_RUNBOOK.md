# Repository migration runbook: GitHub + Cloudflare + host (P0, strict Actions profile from minute zero)

Owner decision 2026-12-02: transfer `CYBERDUDEBIVASH-ECOSYSTEM/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` to the new account
`cdbsentinelapex`, as fast as is safe, and apply the strict Actions profile on the new account from the first minute.

## What the migration does and does not fix

| Restores | Does NOT restore |
|---|---|
| GitHub Actions CI (`ci.yml`) and PR flow | **The customer feed 503.** The feed is published by the host chain, not by GitHub |
| **Static site deploys.** `intel.cyberdudebivash.com` HTML is served by GitHub Pages (`gh-pages` branch, `CNAME` file; response headers carry `x-github-request-id`) behind Cloudflare. Its `last-modified` is **2026-11-26**: no site deploy has been possible since Actions was disabled | KV/R2 backups (a local job is still to be built) |
| Dependabot, code scanning, the `gh` workflow of this team | Paid/PRO features that depend on a fresh feed |

Everything the Worker serves (`/api/*`, `/reports/*`, `/taxii/*`, `/auth/*`) is deployed from the host with `wrangler` and does not
change with the repository owner.

## Evidence this plan is built on (read from the repository and live responses)

* Ruleset `SENTINEL APEX Production Main Protection` (id 21556637) enforces only "no deletion" and "linear history". **There are no required status checks and no required reviews**, so nothing blocks a merge when a gate fails. Fix it on the new repo (step 9).
* Site deploy = `pages-fast-publish.yml` (push to `main`, path-filtered, then a headless-browser smoke test, then publish to `gh-pages`).
* The Worker's `/api/ai/<file>` proxy reads R2 first and falls back to `raw.githubusercontent.com/cyberdudebivash-pvt-ltd/...` (an organisation path, `workers/intel-gateway/src/index.js`). That fallback needs its own small PR after the move.
* After PR 5 only 6 workflows have automatic triggers; `config/actions_budget.json` -> `automatic_allowlist` names the 5 allowed on day one (`revenue-orchestrator` is disabled until the owner says who dispatches to it).
* One more hidden volume source to watch: Dependabot "Graph Update" runs (queued runs of that name appeared in the Nov 14-16 inventory). They are Actions runs; the usage guard counts them.

## Steps (O = owner, C = Claude)

**A. Before the transfer (about 20 minutes)**

1. O: merge the PR that carries this runbook so the repository you move is the hardened one.
2. O (host, PowerShell 7, Administrator): bring the checkout to `main`. `git status --short` must print nothing first.
   `git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM pull --ff-only`
3. O: record the before-state (read-only; save the output):
   ```
   $R='CYBERDUDEBIVASH-ECOSYSTEM/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
   gh api repos/$R/pages --jq '{cname,source,https_enforced,status}'
   gh api repos/$R/rulesets
   gh api repos/$R/actions/secrets --jq '.secrets[].name'
   gh api repos/$R/actions/variables --jq '.variables[].name'
   gh api repos/$R/hooks --jq '.[].config.url'
   gh api repos/$R/keys --jq '.[].title'
   ```
4. O: in the Cloudflare dashboard open DNS for `cyberdudebivash.com`, note the record for `intel` (type and target, proxied or not) and screenshot it. This is the record that changes in step 8.
5. O: the new account has 2FA on and a verified email, and holds no production secret or token.

**B. Transfer and contain (about 15 minutes)**

6. O: old repository -> Settings -> General -> Danger Zone -> Transfer ownership -> `cdbsentinelapex`, keep the repository name
   unchanged, then accept in the new account. GitHub redirects old web and git URLs; never create a new repository under the old name.
7. O (host): authenticate `gh` as the NEW account (`gh auth login`, then `gh auth status` must show `cdbsentinelapex`), install PyYAML
   in a throw-away venv (never in the protected `CDB-APEX-Python314`):
   `py -3 -m venv C:\CDB\tools-venv; C:\CDB\tools-venv\Scripts\pip install pyyaml`
   then bring the repository into the strict profile **before anything runs**:
   ```
   $N='cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
   C:\CDB\tools-venv\Scripts\python.exe ops\actions_budget\apply_actions_profile.py --repo $N            # dry-run: prints the plan
   C:\CDB\tools-venv\Scripts\python.exe ops\actions_budget\apply_actions_profile.py --repo $N --apply    # disables the non-allowlisted automatic workflows (revenue-orchestrator)
   ```
   If Actions is still disabled at repository level on arrival, keep it disabled until the plan above is applied, then enable it
   (Settings -> Actions -> General -> "Allow ... actions" restricted to GitHub-owned and SHA-pinned; workflow permissions
   "Read repository contents"; untick "Allow GitHub Actions to create and approve pull requests").

**C. Pages, DNS, branch rules (about 30 minutes)**

8. O: Settings -> Pages: Source "Deploy from a branch", `gh-pages` / root, custom domain `intel.cyberdudebivash.com`, Enforce HTTPS.
   Account Settings -> Pages -> Add a domain and create the verification TXT record it shows in Cloudflare DNS (prevents domain takeover).
   Then in Cloudflare DNS change the `intel` record target from the old `<owner>.github.io` to `cdbsentinelapex.github.io`.
   Check `last-modified` and `x-github-request-id` on `https://intel.cyberdudebivash.com/`.
9. O: Settings -> Rules: recreate or verify the ruleset (no deletion, linear history) and **add "Require status checks: `CI result`"**
   (appears after the first run of `ci.yml`). `CI result` is the single required check.
10. O: run `ci.yml` once by hand (Actions -> CI -> Run workflow) and confirm every called gate passed; this is the first real execution of
    the consolidated workflow. Then trigger `pages-fast-publish` by hand and confirm the site's `last-modified` moves.
11. O: install the Claude GitHub App on the new repository (it is installed on the old owner's account only).

**D. Close the loop (same day)**

12. C (done in PR 5): `config/factory/jobs.json` `settings.actions_usage.repo` -> the new path. Still to do: the Worker raw-GitHub fallback path;
    documentation links (the 66 files with an older owner name are cosmetic).
13. O (host): `git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM remote set-url origin https://github.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM.git`.
    Pinned host scripts that name `CYBERDUDEBIVASH-ECOSYSTEM/...` in `gh api` calls take the repository as a string; update at use. The QA
    checkout's origin is a local path and is unaffected.
14. O: confirm the usage guard works against the new repository (`actions-usage-guard` in the factory) and that the runs/day stay under the cap.

## Strict profile on the new account (P0 rules that must hold from minute zero)

* Only the allowlisted workflows may fire automatically: `ci.yml`, `pages-fast-publish.yml`, `sast-security-scan.yml`, `sbom-generation.yml`,
  `repository-integrity-check.yml`. The script disables the rest on day one (`revenue-orchestrator`, which has only a `repository_dispatch` trigger).
* Zero scheduled customer-operations jobs (they stay on the local factory); scheduled runs are limited to the three weekly hygiene workflows.
* No secrets in CI. Do not copy `CF_*`, `AWS_*`, backup or Telegram secrets into the new repository. Cloudflare deploys stay on the host.
* Circuit breaker on: 150 runs/day cap, alert at 75 and 120, burst limit 40/hour; the ratchet tests fail any PR that raises usage.
* One push per PR iteration, draft PRs until ready, no bot that pushes commits.

## Action allowlist and Dependabot (strict profile, added after the transfer)

* The repository's allowed-actions list is GENERATED from the workflow files, never typed by hand (Dependabot had already bumped four pinned
  SHAs on the new repository within minutes of the transfer, which would have made a hand-typed list wrong):
  `python3 ops/actions_budget/allowed_actions.py | gh api -X PUT repos/$N/actions/permissions/selected-actions --input -`
  GitHub-owned actions are allowed as a class; every other action is an exact full-SHA pattern, and a tag reference is refused.
* Dependabot is limited to ONE grouped pull request per month (it opened four in 35 minutes on arrival). After merging one, re-run the command
  above so the new pins are approved, then confirm `CI result` is green.
* Keep Actions disabled until this change is merged and the profile is applied: on arrival the old per-gate workflows were still on `main`.

## Rollback

* Transfer: the new owner can transfer the repository back (it must be accepted again). Do not delete anything on either side.
* DNS: put the `intel` target back to the recorded old value.
* Pages: if the domain claim is stuck, remove the custom domain in the NEW repository first, then add it on the old one.
* Actions: `apply_actions_profile.py` is idempotent; `gh workflow enable <file>` restores any single workflow.

## Open decisions

1. Personal account vs Organization as the destination (an Organization avoids the one-free-account question).
2. Whether `platform-build-deploy` (helm/terraform/service builds, 4 path-filtered triggers) is still needed; it is disabled on day one.
3. Whether anything posts to GitHub's dispatch API (decides the fate of `revenue-orchestrator`).
