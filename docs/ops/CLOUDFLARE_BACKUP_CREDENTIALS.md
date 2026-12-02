# Cloudflare credentials for the local backup job (least privilege)

Prepared 2026-12-02 for the `automated-backup` migration (see `docs/ops/ACTIONS_MIGRATION_LEDGER.md`). This lists the
**permissions to create**, derived from what `scripts/backup_kv_to_r2.py`, `scripts/backup_r2.py` and
`scripts/cloudflare_metered_backup_guard.py` actually call. Token **values** are never written to the repository, GitHub or
chat; they are shown once by Cloudflare and go straight into the host's DPAPI vault.

Sources for the permission names: Cloudflare's [R2 API token docs](https://developers.cloudflare.com/r2/api/tokens/),
[token restriction docs](https://developers.cloudflare.com/fundamentals/api/how-to/restrict-tokens/) and the
[KV list-keys API reference](https://developers.cloudflare.com/api/resources/kv/subresources/namespaces/methods/list/).
Cloudflare renames things; confirm each name on screen when creating the token.

## Rules for every token

* **Account-owned** token (Manage Account -> Account API tokens), not a user token, so it survives user changes.
* An **expiry** (TTL) of at most 90 days, and **client IP filtering** to the host's static IP where the creation flow offers it
  (documented for the general API token flow; unconfirmed for the R2-specific flow).
* One token per purpose. Never reuse the publisher's R2 account token or `CDB-APEX-R2-VERIFIER-V1`; do not rotate or broaden them.
* **No write-capable token on `sentinel-apex-data`.** R2 permissions are per bucket, not per prefix, so a token that can write
  backups into that bucket can also overwrite the seven public feed objects and would be a second writer.
* Never: Admin Read & Write, any Edit/Write on KV/D1/Workers, zone or DNS permissions, "All accounts", the Global API key,
  a token without an expiry.

## Tokens to create

| # | Purpose | Where | Permission | Scope |
|---|---|---|---|---|
| T1 | Read Workers KV (list keys, read values) | Account API tokens -> Create custom token | Account -> **Workers KV Storage -> Read** | Account Resources: Include -> this account only |
| T2 | Read the production R2 bucket (list + sampled integrity GETs) | R2 -> Manage R2 API tokens -> Create API token | **Object Read only** | Specific bucket: `sentinel-apex-data` only |
| T3 | Write the backups (choose A or B) | see below | see below | see below |
| T4 (optional) | Usage evidence for the per-run cost attestation | Account API tokens | Account -> **Account Analytics -> Read**; plus a billing/usage **Read** permission if the dashboard lists one (name unconfirmed) | this account only |

**T1 limitation:** KV permissions are account-wide. This token can read every KV namespace in the shared account (all ten
platforms), not just the four the script names. Treat it as high-sensitivity: short TTL, IP filter, vault only, used only by
the backup job.

**T3 option A (recommended): no Cloudflare write credential.** Write encrypted backups to the host (`CDB_BACKUP_DESTINATION=local`,
`CDB_BACKUP_ENCRYPTION_KEY`) and replicate to a second physical location. Zero Class A operations, nothing to leak.

**T3 option B: a separate private bucket.** Create `sentinel-apex-backups` (no public access, no custom domain, no Worker binding).
Token: **Object Read & Write**, specific bucket `sentinel-apex-backups` only.
Today's scripts use one S3 client and `copy_object` / `put_object` against the source bucket (`backup_kv_to_r2.py` writes
`kv-snapshots/...` into `sentinel-apex-data`; `backup_r2.py` writes manifests there too). T2 + T3 therefore needs a small code
change (read with T2, write with T3) before option B can work. **Do not issue a write token on `sentinel-apex-data` as a shortcut.**

## Coverage gaps found while reading the scripts (not fixed here)

* `backup_kv_to_r2.py` names four namespaces (`API_KEYS_KV`, `RATE_LIMIT_KV` (transient keys skipped), `ANALYTICS_KV`,
  `SECURITY_HUB_KV`). The `revenue-engine` Worker also binds `REVENUE_CRM_KV` and `EMAIL_QUEUE_KV`, and `swarm-live` binds
  `SWARM_MISSIONS_KV`; none is backed up. `revenue-engine` also binds a D1 database (`CRM_DB`), which none of these scripts touch.
* `backup_r2.py` backs up `sentinel-apex-data` only (`sentinel-apex-reports` was deliberately removed after the 2026-09 R2 cost incident).

## Cost guard (why this cannot be a naive daily job)

`cloudflare_metered_backup_guard.py` refuses to run unless `CDB_CF_METERED_BACKUP_APPROVED=true` **and** a fresh, owner-reviewed
account-wide usage attestation covers the run (minimum forecast per run: R2 Class A 105, Class B 500, KV reads 4000, KV lists 8,
0.1 GB-month storage). It must be renewed for every run; one permission is never amortized across scheduled jobs. The prior
incident (about 278k GETs/day from an unbounded verify) is why. Design the local job as **weekly**, with the attestation produced
from T4 evidence and confirmed by the owner, not daily and unattended.

## After the local job exists

The GitHub secrets the old workflow used (`CF_API_TOKEN`, `CF_R2_*`, `AWS_*`, `CDB_BACKUP_*`) are write-capable and sit in a place
that is now disabled and about to be transferred. **Identify which token each one holds before revoking anything:** one may be the
same token as the publisher's vault parent, which must not be rotated or broadened without the owner's explicit decision.

## Checklist

1. Create T1 and T2 (and T3 if option B); set TTL and IP filter; copy each secret once into the host vault.
2. Verify each token (account-owned tokens verify at `/accounts/<account_id>/tokens/verify`) from the host, never from chat.
3. Record token **names, scopes and expiry dates** (no values) in the ops ledger.
4. Decide the weekly cadence and who confirms the attestation.
5. Then build the `backup-daily` -> `backup-weekly` local factory job as its own reviewed PR.
