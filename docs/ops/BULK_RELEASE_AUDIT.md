# Bulk release candidate audit (independent, read-only)

`ops/release_audit/bulk_candidate_audit.py` audits a **private bulk release candidate** (the seven public objects plus
their source files and receipt) before anyone spends a publication grant on it.

## Why it exists

The certified host chain (`candidate_verify`, protected admission, the guarded publisher) understands exactly one
shape of release: swap **one** customer record per cycle (`PAIR_COUNT_HOLD`, `new_customer_rows=1`, `retained=499`,
`archive_count=base+1`, `verified_replacements=1`). A recovery release that replaces hundreds of rows cannot pass it.
Bulk verification and admission must therefore be new certified code, and until that exists the candidate needs an
independent check that shares neither code nor authorship with the generator.

The audit is that check. It does **not** replace verification/admission and it authorizes nothing.

## What it guarantees, and what it never does

* Read-only. Never writes to the stage, never opens a socket, never starts a subprocess, never reads a credential,
  never touches authority, claims or the registry. The only file it can create is `--report` (a new file outside the
  stage).
* Reuse, not re-implementation. Policy comes from `scripts/tlp_policy.py`, KEV rows from
  `scripts/cisa_kev_projection.py`, CVSS arithmetic from `scripts/severity_epss_truth.py`, freshness from
  `scripts/public_freshness_contract.py`. They are executed from bytes whose SHA-256 matches `PINS`; any drift refuses
  to run (`A02_PINS`).
* Fail closed. Anything it cannot reproduce is `UNVERIFIED`, never `PASS`.

## Checks

| ID | Verifies |
|---|---|
| A01 | stage path has no symlink / reparse point |
| A02 | the six pinned repo files match their SHA-256 and load from those exact bytes |
| A03 | every file in `receipt.files` matches sha256+bytes; nothing unlisted |
| A04 | receipt digest. If the file embeds `receipt_sha256` it must equal `sha256(canonical receipt without that field)`. If it embeds none (the 88U receipt: the generator only prints it on its console) pass the printed value as `--expected-receipt-sha256`; it must equal `sha256(canonical JSON)` or `sha256(file bytes)`. Without it: `UNVERIFIED`, with both digests reported |
| A05 / A06 | receipt records zero production writes, no publication authorization, expected customer count |
| A10 | seven objects present, strict JSON (no duplicate keys, no NaN) |
| A12 | N unique customer ids, identical across `canonical`/`latest`/`latest_pro`, unique CVEs, count fields consistent |
| A13 | `top10` (hard) and `apex` (soft) ids are inside the roster |
| A14 | every canonical row is the schema-exact approved projection plus `tlp`/`tlp_assignment`, accepted by the real `publication_decision`, equal to its archive row |
| A15 | `severity` is exactly the verified CVSS v3 band; unscored and KEV rows unrated; tiers agree with canonical |
| A16 | KEV rows rebuilt byte-for-byte from the captured raw catalogue with the pinned builder; `kev` is boolean `true` |
| A17 / A17B | NVD rows recomputed against the captured source pages (dates, lifecycle, CVSS); `content_hash` scheme reproduced |
| A18 / A18B | archive ids unique and contain the roster; with `--baseline-archive`, no published history was dropped (legacy KEV rows being replaced are allowed); `archive_delta` in the report breaks the growth into customer rows, archive-only rows, removed and changed rows |
| A18C | with `--baseline-canonical`: customer slots preserved (`new == displaced`); the report's `customer_delta` gives the exact new / retained / displaced counts a bulk plan contract must express |
| A18D / A18E | what the archive additions and changes are (`archive_delta_detail`: by source, publication state, changed fields, TLP decision), and the enforced revision rules: an existing archive row may change only through an NVD revision refresh (fields limited to `content_hash`, `source_modified_at`, `retrieval_timestamp`, `cvss_*`, `metric_validation`, `severity`, `vuln_status`), `source_modified_at`/`retrieval_timestamp` may not move backwards, a change to a raw NVD field (`source_modified_at`, `cvss_score`, `cvss_version`, `cvss_vector`, `vuln_status`) must come with a new `content_hash` (derived fields `severity`, `cvss_severity`, `metric_validation` may change without it but stay bound by the policy check), and every added or changed row must be an approved projection allowed by the TLP policy |
| A19 | coverage figures recomputed from the rows equal the receipt's |
| A20 | every object is fresh under `config/public_freshness_contract.json`; headroom reported |
| A22 | no restricted TLP marking in public objects; no credential-shaped string in any object |

Exit codes: `0` pass, `1` at least one FAIL (see `blocking`), `3` no FAIL but something is `UNVERIFIED`, `2` usage/IO.

## Running it on the host

```powershell
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM fetch origin <branch-or-main>
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM archive --format=zip -o C:\CDB\audit.zip FETCH_HEAD ops/release_audit scripts/tlp_policy.py scripts/cisa_kev_projection.py scripts/severity_epss_truth.py scripts/public_freshness_contract.py config/tlp_publication_policy.json config/public_freshness_contract.json
Expand-Archive C:\CDB\audit.zip C:\CDB\audit
python -I -B C:\CDB\audit\ops\release_audit\bulk_candidate_audit.py --stage <stage dir> --repo C:\CDB\audit --baseline-archive <currently published archive.json> --baseline-canonical <currently published canonical.json> --expected-receipt-sha256 <digest the generator printed> --report C:\CDB\audit-report.json
```

Paste or attach the JSON. `object_shapes` in the report lists each object's keys and row path, which is how the tool is
adapted if a real object differs from what it expects.

## Known limits (do not read PASS as more than it is)

* It proves the candidate is internally consistent, matches its captured sources and the pinned policy. It does not
  prove the sources themselves are correct or complete, and it does not replace the guarded publisher's fences.
* A candidate older than the freshness limit fails `A20` by design. Regenerate at release time and re-run.
* `A17B` and `A16C` depend on the generator's canonicalisation; if it differs they are `UNVERIFIED`, not `FAIL`.
* First real-data run (88U stage, tool 1.0.0): 19 checks PASS including KEV rows rebuilt byte-for-byte and `content_hash` reproduced for all 494 NVD rows; the one FAIL (`A04`) was the tool wrongly assuming the receipt embeds its own digest. Fixed in 1.1.0. The 1.2.0 run characterised the archive change: 74 archive-only rows (all NIST NVD, all policy-allowed) and 144 changed rows (NVD revision refresh: new `retrieval_timestamp` on all, new `content_hash`/`source_modified_at` on 135, newly published CVSS on 111, none outside the allowed fields). 1.3.0 turned that pattern into the enforced rule `A18E`; its first real run failed on 5 rows because it treated the platform-derived `severity` like raw NVD content. 1.3.1 separates raw from derived fields and records which field sets changed without a new `content_hash` (`changed_without_content_hash_fieldsets`) so the evidence is in the report.
* Pins: change `PINS` only in the same reviewed change that changes a pinned file
  (`test_shipped_pins_match_this_checkout` enforces it).
