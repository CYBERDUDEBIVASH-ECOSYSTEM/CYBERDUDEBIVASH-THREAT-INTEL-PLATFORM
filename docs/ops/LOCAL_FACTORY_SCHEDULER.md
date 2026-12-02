# Local factory scheduler (CDB-APEX-FACTORY)

Status: v1.0.0, owner-requested 2026-12-02. Replaces GitHub Actions *scheduling* for the product runtime (the
lean-profile and the job takeover list: `docs/ops/ACTIONS_LEAN_PROFILE_AND_FACTORY_TAKEOVER.md`).
**Not Windows-verified until you run `Test-CdbFactory.ps1` on the host.** Everything else is covered by tests that ran
on Linux, including real cross-process locking and a live read-only probe of production health.

## What it is, and what it deliberately is not
It is an **orchestration layer**: stateless ticks, durable state (SQLite), single-flight jobs, catch-up after
sleep/reboot, bounded retries with backoff, HOLD parking, STOP controls, journal, freshness watchdog, alerts.

It **never**: publishes to R2, edits `authority-state.json`, holds a credential, creates the publisher lock,
recreates/re-credentials/stops any existing `CDB-APEX-*` task, or changes power settings. Publication stays in the
certified publisher; the scheduler only *triggers* certified pieces and *verifies the customer-visible result*.

## Design
| Concern | Behaviour |
|---|---|
| Missed runs (sleep, shutdown, update reboot) | A tick reads durable state; an overdue job runs **once** (catch-up), never a backlog. |
| Overlap | Per-job and per-lock-group OS file locks (released by the OS if the process dies) + Task Scheduler `IgnoreNew`. |
| Failures | Bounded step retries; job backoff `backoff_minutes`; parked after `max_consecutive_failures`; cleared only by `reset JOB`. |
| HOLD ("preserve evidence") | `hold_exit_codes` / `hold_markers` park immediately, **no automatic retry**, critical alert. |
| Freshness | `freshness-watchdog` probes public `/api/health` every 10 min. Thresholds are *minutes before the limit*, applied to `config/public_freshness_contract.json` (6 h): the publish job is made due 120 min before the limit (4 h, matching the existing `apex_freshness_monitor_v1_0_1.py` intervention threshold of 14,400 s), warn at 60 (5 h), critical at 30 (5.5 h), and a "failing closed" alert once expired. Alerts name the exact blocker (authority, STOP, parked, no publish job). |
| Release authority | Publish-class jobs must set `requires_authority`. The file is read **read-only, default-deny**: missing/unreadable/unknown mode = blocked (not counted as a failure). `allow_modes` ships empty. |
| Lanes | `fast` (watchdog, task health) and `cycle` (the 4-hour job) are separate Task Scheduler tasks so a long cycle cannot starve the alert. |
| Secrets | None in the repo. Commands get an env **allowlist**; a step must name any extra variable. Alerts use `TELEGRAM_OPS_BOT_TOKEN` / `TELEGRAM_OPS_CHAT_ID` only (never the public channel). Journal and alerts are redacted. |
| Commands | argv lists only (no shell). Scheduled-task steps may only name `CDB-APEX-*`. An enabled job may not contain `@@` template markers. |

## Install on the host (Windows, PowerShell 7)
1. Extract only what is needed (the clone is sparse): `git archive --format=zip -o factory.zip <commit> ops config`, expand to e.g. `C:\CDB\factory`.
2. `.\ops\local_factory\windows\Test-CdbFactory.ps1 -RepoRoot C:\CDB\factory` -> expect `FACTORY_SMOKE_PASS`.
3. `.\ops\local_factory\windows\Register-CdbFactoryTasks.ps1 -RepoRoot C:\CDB\factory` (plan only); then add `-Apply -RunAsUser '<machine>\CDB-APEX-Worker'`. It registers only `CDB-APEX-FACTORY-FAST-V1` (5 min) and `CDB-APEX-FACTORY-CYCLE-V1` (15 min).
   - Worker account (unattended across reboots; asks for that account's password once, never stored): `-Apply -RunAsUser '<machine>\CDB-APEX-Worker'`. The worker must be able to *see* the CDB-APEX-* tasks, or `automation-task-health` will report them missing.
   - No password at hand: `-Apply -Interactive` registers for the current user at limited privilege (no password stored); runs while that user is logged on, including locked/asleep, but **stops at logoff or reboot**.
4. Give that account the ops alert variables `TELEGRAM_OPS_BOT_TOKEN` and `TELEGRAM_OPS_CHAT_ID`. Without them alerts are journaled only.
5. Check: `python -I -B ops\local_factory\cli.py status`.

Day to day: `status` (due / parked / blocked, last health), `run JOB`, `reset JOB`, and `STOP` / `STOP-<job>` files in the data dir (the existing `ops-controller-v1\STOP` is also honoured).

## Enabling the unattended 4-hour cycle (`intel-cycle-4h`) - checklist
It ships **disabled** as a template. Do not enable it until all of these are true:
- [ ] The certified end-to-end entrypoint replaces `@@CERTIFIED_END_TO_END_PUBLISH_ENTRYPOINT@@` (generate -> protect -> admit -> publish, with the shared publisher lock, conditional writes and rollback set). The scheduler will not invent this.
- [ ] The ingest steps match your real order (they point at the existing `CDB-APEX-NVD-INGEST-V1` / `CDB-APEX-KEV-DELTA-V1`).
- [ ] The owner has set a scoped, time-boxed release authority and listed its mode in `settings.authority.allow_modes` (an Administrator action on the host).
- [ ] `hold_exit_codes` / `hold_markers` match how the entrypoint signals "preserve evidence".
- [ ] Writer exclusion is confirmed: no Actions publisher is active (lean profile merged (PR #1138), Actions schedules off).
- [ ] The final step `verify-live-freshness` passes against production: the cycle is only "done" when customers see fresh data.

## Per-task exit codes (`watched_tasks[].ok_results`)
A monitor task may exit non-zero by design (for example a freshness checker returning "stale"). List such codes in `ok_results` (default `[0]`) so `automation-task-health` does not alarm on them; any other code still alerts.

Shipped example, from reading the real monitor: `CDB-APEX-INTEL-FRESHNESS-V1` (`apex_freshness_monitor_v1_0_1.py`) exits with the *production* state: 0 fresh, 2 warning (>= 4 h), 3 outage (non-200) or stale (>= 6 h), 4 unknown (bad schema / transport failure), 5 HOLD (wrong identity, STOP marker, local failure). So `ok_results` is `[0, 2, 3]`; 4 and 5 still alert because they mean the monitor itself is unhealthy. Production-state alerts come from the factory's `freshness-watchdog`, so the two do not double-alert.

## Not covered yet (honest list)
- Verified on the Windows host (2026-12-02): selftest, registry, NTFS locking, the task-listing adapter, the production health probe over the host's TLS. **Not yet run on Windows:** `Start-ScheduledTask` triggering (`run_and_wait`), `Register-CdbFactoryTasks.ps1 -Apply`, alert delivery.
- The P1 customer-data jobs in the takeover doc (dashboard feeds, AI tracker, status.json, detection rules, SLA heartbeat) are not implemented here; add them as jobs once their commands are known.
- One laptop is a single point of failure. Mitigations here: catch-up, restart-on-failure, watchdog and alerts. The power plan (never sleep on AC) is yours to set; this package changes none.
- Alerts reach you only if the ops channel is configured and the laptop has internet.
