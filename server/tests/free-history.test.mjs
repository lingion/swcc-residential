import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Normalizer } from '../src/normalizer.mjs';
import { collectFreePoolHistory, loadFreePoolHistorySnapshots, mergeFreePoolHistory, requestFreePoolHistoryJson, saveFreePoolHistorySnapshot } from '../src/free_history.mjs';

function candidate(name, server) {
  Normalizer.setHmacSecret('history-test');
  return normalize(name, server);
}
function normalize(name, server) {
  return {
    fingerprint: Normalizer.calculateFingerprint({ type: 'trojan', server, port: 443, password: 'pw' }),
    sourceId: 'test',
    proxyDict: { name, type: 'trojan', server, port: 443, password: 'pw', udp: true },
  };
}

test('Historical longevity matches normalized identities across names and process secrets', () => {
  Normalizer.setHmacSecret('history-test');
  const current = [candidate('new display name', 'same.example'), candidate('new', 'new.example')];
  const snapshots = [
    { key: 'old', repo: 'owner/repo', committedAt: '2026-12-01T00:00:00Z', nodes: [normalize('old display name', 'same.example'), normalize('expired', 'old.example')] },
    { key: 'new', repo: 'owner/repo', committedAt: '2026-12-04T00:00:00Z', nodes: [normalize('another name', 'same.example'), normalize('restored', 'restored.example'), normalize('restored', 'restored.example')] },
  ];
  const result = mergeFreePoolHistory(current, snapshots, { minimumHours: 48 });
  assert.deepEqual(result.candidates.map((item) => item.proxyDict.server), ['same.example']);
  assert.equal(result.candidates[0].observed_snapshots, 2);
  assert.equal(result.candidates[0].observed_span_hours, 72);

  Normalizer.setHmacSecret('another-process');
  const restored = mergeFreePoolHistory([candidate('restored', 'restored.example')], snapshots, { minimumHours: 0 });
  assert.deepEqual(restored.candidates.map((item) => item.proxyDict.server).sort(), ['old.example', 'restored.example', 'same.example']);
  const restoredLong = mergeFreePoolHistory([], snapshots);
  assert.deepEqual(restoredLong.candidates.map((item) => item.proxyDict.server), ['same.example']);
  assert.equal(restored.candidates[0].observed_snapshots, 2);
  const short = mergeFreePoolHistory([], snapshots, { minimumHours: 48 });
  assert.equal(short.candidates.length, 1);
  assert.equal(short.rejected_short_history, 2);
});

test('Latest dated snapshot supplies restored credentials without changing the stable identity', () => {
  Normalizer.setHmacSecret('history-test');
  const old = normalize('old', 'same.example');
  const latest = normalize('latest', 'same.example');
  latest.proxyDict['reality-opts'] = { 'public-key': 'new-key' };
  const result = mergeFreePoolHistory([], [
    { key: 'latest', repo: 'owner/repo', committedAt: '2026-12-03T00:00:00Z', nodes: [latest] },
    { key: 'old', repo: 'owner/repo', committedAt: '2026-12-01T00:00:00Z', nodes: [old] },
  ]);
  assert.equal(result.candidates[0].proxyDict.name, 'latest');
  assert.equal(result.candidates[0].fingerprint, Normalizer.calculateFingerprint(latest.proxyDict));
});

test('Historical evidence requires distinct dated snapshots', () => {
  Normalizer.setHmacSecret('history-test');
  const current = [candidate('node', 'same.example')];
  const nodes = [normalize('node', 'same.example')];
  const result = mergeFreePoolHistory(current, [
    { key: 'a', repo: 'owner/repo', committedAt: 'bad-date', nodes },
    { key: 'b', repo: 'owner/repo', committedAt: 'bad-date', nodes },
  ], { minimumHours: 24 });
  assert.equal(result.candidates.length, 0);
  assert.equal(result.invalidSnapshots, 2);
});

test('Snapshot cache rejects missing timestamps and corrupt JSON without fabricating evidence', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-history-'));
  const valid = { key: 'valid', repo: 'owner/repo', committedAt: '2026-12-01T00:00:00Z', nodes: [normalize('node', 'same.example')] };
  saveFreePoolHistorySnapshot(directory, valid);
  fs.writeFileSync(path.join(directory, 'corrupt.json'), '{bad json');
  fs.writeFileSync(path.join(directory, 'untimed.json'), JSON.stringify({ ...valid, key: 'untimed', committedAt: '' }));
  const loaded = await loadFreePoolHistorySnapshots(directory);
  assert.equal(loaded.length, 1);
  assert.deepEqual(loaded[0].nodes, valid.nodes);
  assert.equal(loaded[0].committedAt, valid.committedAt);
  assert.equal(loaded[0].schema_version, 1);
});

test('History API retries transient failures and succeeds with the fetched JSON', async () => {
  let attempts = 0;
  const result = await requestFreePoolHistoryJson('https://api.github.test/commits', {
    retries: 3,
    wait: () => Promise.resolve(),
    fetch: async () => {
      attempts += 1;
      if (attempts < 3) return { ok: false, status: 503, statusText: 'Unavailable' };
      return { ok: true, json: async () => ({ sha: 'real-sha' }) };
    },
  });
  assert.equal(result.sha, 'real-sha');
  assert.equal(attempts, 3);
});

test('Collector persists commit dates with parsed nodes and reuses cached snapshots', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-collector-'));
  const yaml = 'proxies:\n  - name: public-node\n    type: trojan\n    server: same.example\n    port: 443\n    password: pw';
  let requests = 0;
  const fetch = async (url) => {
    requests += 1;
    return {
      ok: true,
      json: async () => url.includes('/commits?')
        ? [{ sha: 'abcdef0123456789abcdef0123456789abcdef01', commit: { committer: { date: '2026-12-03T00:00:00Z' } } }]
        : { content: Buffer.from(yaml).toString('base64') },
    };
  };
  const first = await collectFreePoolHistory({ directory, sources: [{ repo: 'owner/repo', path: 'clash.yml' }], fetch, retries: 1 });
  assert.equal(first.snapshots[0].committedAt, '2026-12-03T00:00:00Z');
  assert.equal(first.snapshots[0].nodes[0].proxyDict.server, 'same.example');
  const cached = await collectFreePoolHistory({ directory, sources: [{ repo: 'owner/repo', path: 'clash.yml' }], fetch, retries: 1 });
  assert.equal(cached.snapshots.length, 1);
  assert.equal(requests, 3);
});

test('Collector fetches independent commit contents concurrently up to five requests', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-collector-concurrency-'));
  let active = 0;
  let maximum = 0;
  const fetch = async (url) => {
    if (url.includes('/commits?')) return { ok: true, json: async () => Array.from({ length: 8 }, (_, index) => ({ sha: String(index).repeat(40), commit: { committer: { date: '2026-12-03T00:00:00Z' } } })) };
    active += 1;
    maximum = Math.max(maximum, active);
    await new Promise((resolve) => setTimeout(resolve, 10));
    active -= 1;
    return { ok: true, json: async () => ({ content: Buffer.from('proxies: []').toString('base64') }) };
  };
  const result = await collectFreePoolHistory({ directory, sources: [{ repo: 'owner/repo', path: 'clash.yml' }], fetch, retries: 1 });
  assert.equal(result.snapshots.length, 8);
  assert.equal(maximum, 5);
});
