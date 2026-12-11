import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const here = path.dirname(fileURLToPath(import.meta.url));
const workflowPath = path.resolve(here, '../../.github/workflows/deploy-gns-container.yml');
const workflow = yaml.load(fs.readFileSync(workflowPath, 'utf8'));
const source = fs.readFileSync(workflowPath, 'utf8');

test('Cloud verification is scheduled on GitHub Ubuntu without a phone runner', () => {
  assert.ok(workflow.on.schedule?.length > 0);
  assert.equal(workflow.jobs['verify-cloud']['runs-on'], 'ubuntu-latest');
  assert.doesNotMatch(source, /swcc-huawei|SWCC_ANDROID|\badb\b|flclash/i);
});

test('Artifact verification locks the 80-100 relay floor and the complete standard inventory', () => {
  const verify = fs.readFileSync(path.resolve(here, '../scripts/verify-artifacts.mjs'), 'utf8');
  assert.match(verify, /SWCC_CLOUD_MIN_PUBLISH \|\| 80/);
  assert.match(verify, /published < minPublish \|\| freeStatus\.published > 100/);
  assert.match(verify, /members\.length < minPublish \|\| members\.length > 100/);
  assert.match(verify, /new Set\(members\)\.size !== members\.length/);
  assert.doesNotMatch(verify, /expectedStandard\.length !== 34/);
  assert.match(verify, /loadResidentialConfig/);
  assert.match(verify, /GNS_RESIDENTIAL_JSON/);
  assert.match(verify, /expectedStandard\.length !== configuredStandard\.length/);
  assert.match(verify, /missingStandard/);
  const generate = fs.readFileSync(path.resolve(here, '../scripts/generate-free-once.mjs'), 'utf8');
  assert.match(generate, /requireFinalCloudPass\(verification, candidateArtifact\.candidates, minPublish\)/);
  assert.match(generate, /const selected = enriched/);
  assert.doesNotMatch(generate, /standardExits\.length !== 34/);
  assert.match(generate, /loadResidentialConfig\(\s*path\.join\(root, 'config\/residential\.json'\),\s*process\.env\.GNS_RESIDENTIAL_JSON \|\| ''\s*\)/);
  assert.match(generate, /standardExits\.length !== configuredStandard\.length/);
});

test('Artifact verification step receives the residential inventory truth source', () => {
  const step = workflow.jobs.deploy.steps.find((item) => item?.name === 'Verify generated artifacts');
  assert.ok(step, 'verify artifacts step must exist');
  assert.equal(step.env?.GNS_RESIDENTIAL_JSON, '${{ secrets.GNS_RESIDENTIAL_JSON }}');
});

test('Main subscription exports the complete standard residential inventory to the free pool', () => {
  const generate = fs.readFileSync(path.resolve(here, '../scripts/generate-once.mjs'), 'utf8');
  assert.match(generate, /residential\.exits\.filter\(\(exit\) => exit\.tier === 'standard'\)/);
  assert.doesNotMatch(generate, /const standardExits = selectEligibleStandardExits/);
});

test('Cloud verification restores state and deploy requires a ready 100-pass group', () => {
  const verify = workflow.jobs['verify-cloud'];
  const serialized = JSON.stringify(verify);
  assert.match(serialized, /free-cloud-state/);
  assert.match(serialized, /verify-free-cloud\.mjs/);
  assert.match(serialized, /free-cloud-final/);
  assert.equal(workflow.jobs.deploy.needs.includes('verify-cloud'), true);
  assert.equal(workflow.jobs.deploy.if, "needs.verify-cloud.outputs.ready == 'true'");
  assert.match(JSON.stringify(workflow.jobs.deploy), /free-cloud-final/);
});

test('Cloud verification expands the live batch to 800 candidates', () => {
  const verify = fs.readFileSync(path.resolve(here, '../scripts/verify-free-cloud.mjs'), 'utf8');
  assert.match(verify, /SWCC_CLOUD_BATCH_SIZE \|\| 800/);
});
