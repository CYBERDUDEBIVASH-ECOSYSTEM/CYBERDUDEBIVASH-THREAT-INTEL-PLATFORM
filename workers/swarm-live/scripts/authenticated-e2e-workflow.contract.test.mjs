import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const workflow = readFileSync('../../.github/workflows/swarm-v4470-authenticated-e2e-cert.yml', 'utf8');

test('authenticated production E2E gate requires full-fabric discovery and completion', () => {
  assert.ok(workflow.includes("SENTINEL_SWARM_DISCOVER_FULL_FABRIC: 'true'"));
  assert.ok(workflow.includes("SENTINEL_SWARM_REQUIRE_FULL_FABRIC: 'true'"));
  assert.ok(workflow.includes("POSTDEMO_REQUIRE_FULL_FABRIC: 'true'"));
  assert.ok(workflow.includes('npm run release:validate:live'));
  assert.ok(workflow.includes('npm run post-demo:certify'));
  assert.ok(workflow.includes("result.mission_quality !== 'FULL_FABRIC_COMPLETE'"));
});

test('temporary production credential is masked and never printed by the workflow', () => {
  assert.ok(workflow.includes("'::add-mask::' + state.raw_key"));
  assert.ok(workflow.includes("'SENTINEL_API_KEY=' + state.raw_key"));
  assert.ok(workflow.includes('Raw credential was not printed.'));
  assert.equal(workflow.includes('echo "$SENTINEL_API_KEY"'), false);
  assert.equal(workflow.includes('echo "${SENTINEL_API_KEY}"'), false);
});

test('credential cleanup is unconditional after key-creation step and uses fail-closed revoke operator', () => {
  assert.ok(workflow.includes("if: always() && steps.demo_key.outcome != 'skipped'"));
  assert.ok(workflow.includes('node scripts/demo-key-operator.mjs revoke'));
  assert.ok(workflow.includes('Credential lifecycle: created -> certified -> revoked'));
});

test('workflow executes regression and Wrangler dry-run before creating production credential state', () => {
  const gate = workflow.indexOf('Static + regression gate before touching production credential state');
  const create = workflow.indexOf('Create short-lived production demo credential');
  assert.ok(gate >= 0 && create > gate);
  const preCreate = workflow.slice(gate, create);
  assert.ok(preCreate.includes('npm run check'));
  assert.ok(preCreate.includes('npm test'));
  assert.ok(preCreate.includes('npm run deploy:dry'));
  assert.ok(preCreate.includes('npm run release:validate'));
});

test('CI clipboard handling is non-persistent, GUI-free, and cannot hang indefinitely', () => {
  // An in-flight run holds a short-lived production credential with revocation pending: it must never be cancelled.
  assert.ok(workflow.includes('cancel-in-progress: false'));
  assert.equal(workflow.includes('cancel-in-progress: true'), false);
  assert.ok(workflow.includes('Install zero-persistence clipboard sink'));
  assert.ok(workflow.includes('cat >/dev/null'));
  assert.equal(workflow.includes('xvfb-run'), false);
  assert.equal(workflow.includes('apt-get install -y -qq xclip xvfb'), false);
  assert.ok(workflow.includes('timeout-minutes: 4'));
  assert.ok(workflow.includes('timeout-minutes: 6'));
});

test('P0: authenticated production certification is manual-only, SHA-bound and cannot overlap credential lifecycles', () => {
  // It mints and revokes a short-lived production credential, so no push, pull_request, schedule or workflow_run
  // trigger may start it (paid IOC exporter/publisher changes are certified by an operator dispatching this workflow).
  const triggers = workflow.slice(workflow.indexOf('\non:'), workflow.indexOf('\npermissions:'));
  assert.ok(triggers.includes('  workflow_dispatch:'));
  for (const forbidden of ['push:', 'pull_request', 'pull_request_target:', 'schedule:', 'workflow_run:', 'workflow_call:', 'repository_dispatch:']) {
    assert.equal(triggers.includes(forbidden), false, `V4.47 must not be triggered by ${forbidden}`);
  }
  assert.ok(triggers.includes('approved_commit_sha:') && triggers.includes('required: true'));
  assert.ok(workflow.includes("github.event_name == 'workflow_dispatch'"));
  assert.ok(workflow.includes("github.ref == 'refs/heads/main'"));
  assert.ok(workflow.includes('inputs.approved_commit_sha == github.sha'), 'V4.47 must run only the exact approved main HEAD');
  assert.ok(workflow.includes('group: swarm-v4470-authenticated-production-e2e'), 'V4.47 cannot overlap credential lifecycles');
  assert.ok(workflow.includes('cancel-in-progress: false'));
});
