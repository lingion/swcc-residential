import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const server = path.resolve(here, '..');
const script = path.join(server, 'scripts/verify-free-cloud.mjs');
const fixture = path.join(here, 'fixtures/fake-cloud-probe.mjs');
const candidates = Array.from({ length: 100 }, (_, index) => ({
  fingerprint: `node-${String(index).padStart(3, '0')}`,
  proxyDict: { type: 'ss', server: '127.0.0.1', port: 443, cipher: 'aes-128-gcm', password: 'test' },
}));
const run = (dir, fail = false, finalFailures = 0, rotate = false, hardLimit = 0) => spawnSync(process.execPath, [script], {
  cwd: dir, encoding: 'utf8',
  env: { ...process.env, SWCC_CLOUD_DATA_DIR: path.join(dir, 'data'), SWCC_CLOUD_PROBE_SCRIPT: fixture, SWCC_CLOUD_RECHECK_WAIT_MS: '0', SWCC_TEST_FAIL: String(fail), SWCC_TEST_FINAL_FAILURES: String(finalFailures), SWCC_TEST_FINAL_ROTATE: String(rotate), SWCC_TEST_FINAL_HARD_LIMIT: String(hardLimit) },
});
const setup = (count = 100) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-cloud-orchestration-'));
  fs.mkdirSync(path.join(dir, 'data'));
  const input = Array.from({ length: count }, (_, index) => ({
    fingerprint: `node-${String(index).padStart(3, '0')}`,
    proxyDict: { type: 'ss', server: '127.0.0.1', port: 443, cipher: 'aes-128-gcm', password: 'test' },
  }));
  fs.writeFileSync(path.join(dir, 'data/free-candidates.json'), JSON.stringify({ candidates: input }));
  return dir;
};

test('Cloud orchestration rechecks then releases the exact same 100 passing identities', () => {
  const dir = setup();
  const result = run(dir);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  assert.match(result.stdout, /"ready":true/);
  const selected = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-candidates-final.json'), 'utf8')).candidates;
  const evidence = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-cn-results-final.json'), 'utf8')).results;
  assert.equal(selected.length, 100);
  assert.equal(evidence.length, 100);
  assert.deepEqual(selected.map((item) => item.fingerprint), evidence.map((item) => item.fingerprint));
  const state = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-cloud-state.json'), 'utf8'));
  assert.equal(state.verified.length, 100);
});

test('Cloud orchestration refills final failures and passes one fixed 100-node group', () => {
  const dir = setup(120);
  const result = run(dir, false, 10);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const selected = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-candidates-final.json'), 'utf8')).candidates;
  const evidence = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-cn-results-final.json'), 'utf8')).results;
  assert.equal(selected.length, 100);
  assert.deepEqual(selected.map((item) => item.fingerprint), evidence.map((item) => item.fingerprint));
  assert.ok(evidence.every((row) => row.ok && row.https && row.stable_passes === 2));
});

test('Cloud orchestration banks passing evidence across final attempts despite per-probe jitter', () => {
  const dir = setup(120);
  const result = run(dir, false, 0, true);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  const selected = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-candidates-final.json'), 'utf8')).candidates;
  const evidence = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-cn-results-final.json'), 'utf8')).results;
  assert.equal(selected.length, 100);
  assert.equal(new Set(selected.map((item) => item.fingerprint)).size, 100);
  assert.deepEqual(selected.map((item) => item.fingerprint), evidence.map((item) => item.fingerprint));
  assert.ok(evidence.every((row) => row.ok && row.https && row.stable_passes === 2));
  assert.ok(selected.every((item) => item.cnProbe && item.cnProbe.ok && item.cnProbe.stable_passes === 2));
});

test('Cloud orchestration publishes when the same round banks between 80 and 100 passes', () => {
  const dir = setup(120);
  const result = run(dir, false, 0, false, 85);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  assert.match(result.stdout, /"ready":true/);
  const selected = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-candidates-final.json'), 'utf8')).candidates;
  const evidence = JSON.parse(fs.readFileSync(path.join(dir, 'data/free-cn-results-final.json'), 'utf8')).results;
  assert.ok(selected.length >= 80 && selected.length <= 100);
  assert.deepEqual(selected.map((item) => item.fingerprint), evidence.map((item) => item.fingerprint));
  assert.ok(evidence.every((row) => row.ok && row.https && row.stable_passes === 2));
});

test('Cloud orchestration withholds deployment below the 80-pass floor', () => {
  const dir = setup(120);
  const result = run(dir, false, 0, false, 79);
  assert.notEqual(result.status, 0);
  assert.equal(fs.existsSync(path.join(dir, 'data/free-candidates-final.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'data/free-cloud-state.json')), true);
});

test('Cloud orchestration preserves state but withholds deployment below 100 current passes', () => {
  const dir = setup();
  assert.equal(run(dir).status, 0);
  const result = run(dir, true);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Final cloud group failed: 0\/\d+ full-tunnel passes/);
  assert.equal(fs.existsSync(path.join(dir, 'data/free-candidates-final.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'data/free-cloud-state.json')), true);
});
