"""Lean CI-only GitHub Actions profile (owner decision 2026-12-02).

Why: GitHub Actions was disabled twice (Nov 14, Nov 26) after run volume rose 3-4x above the
~140/day baseline, and GitHub's Actions terms restrict use unrelated to the production, testing,
deployment or publication of the software project (and "serverless application" use). The customer
data pipeline and uptime monitors are the product's RUNTIME, not its build, so they now run from
the local automation factory. Actions keeps CI gates, security scans, SBOM, site deploy and manual
Worker deploy.

Second reason (safety): if Actions is reinstated, any scheduled Actions workflow that writes R2 or
customer data would become a SECOND WRITER next to the factory's guarded, registry-tracked
publication and could overwrite it with stale data (this repo already disabled r2-data-sync for
exactly that). These tests make that regression impossible to introduce silently.

To change the profile, edit the sets below in a reviewed PR; do not weaken the assertions.
"""
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
AUTOMATIC = ("schedule", "push", "pull_request", "pull_request_target", "workflow_run",
             "repository_dispatch", "release", "workflow_call")

# Data-pipeline writers, the freshness guard and monitors/engines: MANUAL ONLY (workflow_dispatch).
MANUAL_ONLY = {
    # customer data pipeline (writes R2 / customer-served data)
    "sentinel-apex.yml", "generate-and-sync.yml", "dashboard-feeds-sync.yml", "multi-source-intel.yml",
    "ai-predictions.yml", "genesis-powerhouse.yml", "sovereign-platform.yml", "weekly-threat-brief.yml",
    "detection-engine.yml",
    # freshness guard + monitors/engines (the factory's guardian/freshness tasks own these roles)
    "intel-freshness-guard.yml", "deploy-drift-watchdog.yml", "sla-heartbeat.yml", "enterprise-alerts.yml",
    "self-healing.yml", "pipeline-staleness-monitor.yml", "production-hardening-final.yml",
    "enterprise-governance.yml", "enterprise-intel-quality.yml", "ui-file-guardian.yml",
    "precognition-engine.yml", "status-monitor.yml", "autonomous-guardian.yml",
    "enterprise-observability.yml", "bughunter-resilient.yml", "zerodayhunter.yml",
    # dormant product-factory chain: listens for a workflow name that no longer exists and holds R2 credentials
    "sentinel-factory.yml",
    # internal engine chain, already disabled earlier the same day
    "convergence.yml", "omnishield.yml", "arsenal.yml", "ai-threat-analyst.yml",
    # customer operations migrated to the local factory (strict profile v2, PR 2, 2026-12-02).
    # See docs/ops/ACTIONS_MIGRATION_LEDGER.md. Runtime jobs, not CI: they must never run on GitHub automatically.
    "automated-backup.yml", "commercial-customer-ops-certification.yml", "telegram-revenue.yml",
    "lead_autoresponder.yml", "report-engine.yml", "weekly-analyst-briefing.yml",
    "storage-governance.yml", "storage-lifecycle-governance.yml",
}

# Workflows that may keep automatic triggers: CI gates, security, SBOM, site/Worker deploy and the
# customer-operations jobs deliberately NOT migrated yet (payments/provisioning, backups, acceptance
# tests, marketing, weekly briefs). Anything else with an automatic trigger fails the profile.
AUTOMATIC_ALLOWED = {
    "access-governance-gate.yml", "intel-gateway-regression-gate.yml", "report-generator-regression-gate.yml",
    "gateway-js-sast-gate.yml", "sast-security-scan.yml", "r2-finops-regression-gate.yml",
    "p0-eicc-premerge-gate.yml", "frontend-integrity-sync.yml", "swarm-live-regression-gate.yml",
    "sbom-generation.yml", "repository-integrity-check.yml", "platform-build-deploy.yml",
    "sentinel-branding-check.yml", "revenue-manual-payment-authority-gate.yml",
    "pages-fast-publish.yml", "post-deploy-validation.yml",
    # ci.yml is the ONE automatic CI workflow (strict profile v2 PR 4). It calls the nine path-routed gates above as reusable
    # workflows (their own push/pull_request triggers were removed); tests/test_ci_consolidation.py enforces the wiring.
    "ci.yml",
    # revenue-orchestrator keeps only its repository_dispatch trigger (schedule removed, strict profile v2 PR 2)
    "revenue-orchestrator.yml",
    # inert: workflow_run targets that only fire when another (manual-only) workflow runs
    "master-deployment-orchestrator.yml", "malware-customer-benchmark.yml",
}


def _on(path):
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    on = doc.get(True, doc.get("on"))  # bare `on:` parses as True
    if isinstance(on, str):
        on = {on: None}
    if isinstance(on, list):
        on = {k: None for k in on}
    return on if isinstance(on, dict) else {}


def _all():
    return sorted(WORKFLOWS.glob("*.yml"))


@pytest.mark.parametrize("name", sorted(MANUAL_ONLY))
def test_pipeline_and_monitor_workflows_are_manual_only(name):
    path = WORKFLOWS / name
    assert path.exists(), name
    on = _on(path)
    assert "workflow_dispatch" in on, f"{name} must stay runnable by hand"
    auto = [t for t in AUTOMATIC if t in on]
    assert not auto, f"{name} must not have automatic triggers in the lean profile: {auto}"


def test_no_unlisted_workflow_has_an_automatic_trigger():
    offenders = {}
    for path in _all():
        if path.name in AUTOMATIC_ALLOWED or path.name in MANUAL_ONLY:
            continue
        auto = [t for t in AUTOMATIC if t in _on(path)]
        if auto:
            offenders[path.name] = auto
    assert not offenders, f"workflows outside the reviewed lean profile gained automatic triggers: {offenders}"


def test_profile_sets_do_not_overlap_and_reference_real_files():
    assert not (MANUAL_ONLY & AUTOMATIC_ALLOWED)
    present = {p.name for p in _all()}
    assert not (MANUAL_ONLY | AUTOMATIC_ALLOWED) - present, "profile names a workflow that does not exist"


def test_r2_writers_cannot_run_unattended_except_reviewed_customer_ops():
    """No workflow holding R2/Cloudflare credentials may run automatically unless reviewed.

    reviewed_ops: customer-operations jobs deliberately kept (backups, payment provisioning).
    ci_checks: CI/deploy workflows that only mention R2/Cloudflare for read-only checks or site deploy.
    """
    reviewed_ops = {"automated-backup.yml", "revenue-orchestrator.yml"}
    ci_checks = {"intel-gateway-regression-gate.yml", "report-generator-regression-gate.yml",
                 "r2-finops-regression-gate.yml", "revenue-manual-payment-authority-gate.yml",
                 "swarm-live-regression-gate.yml", "repository-integrity-check.yml",
                 "pages-fast-publish.yml", "frontend-integrity-sync.yml"}
    offenders = []
    for path in _all():
        text = path.read_text(encoding="utf-8", errors="replace")
        holds_credentials = "CF_R2_" in text or "CLOUDFLARE_API_TOKEN" in text
        if holds_credentials and path.name not in reviewed_ops | ci_checks and [t for t in AUTOMATIC if t in _on(path)]:
            offenders.append(path.name)
    assert not offenders, f"unattended R2/Cloudflare-credential workflows outside the reviewed set: {offenders}"
