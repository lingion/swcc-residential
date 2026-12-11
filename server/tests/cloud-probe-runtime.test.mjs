import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isFullTunnelPass,
  mergeCloudProbeState,
  requireFinalCloudPass,
  selectCloudProbeBatch,
  selectFinalCloudGroup,
} from '../src/cloud_probe_runtime.mjs';

const candidate = (id) => ({ fingerprint: id, proxyDict: { type: 'ss', server: `${id}.example.com`, port: 443 } });
const pass = (id, ip = '203.0.113.1') => ({ fingerprint: id, checked: true, ok: true, https: true, stable_passes: 2, egress_ip: ip });
const fail = (id) => ({ fingerprint: id, checked: true, ok: false, https: false, error: 'timeout' });

test('Cloud probing accepts only two complete HTTPS and egress passes', () => {
  assert.equal(isFullTunnelPass(pass('a')), true);
  assert.equal(isFullTunnelPass({ ...pass('a'), stable_passes: 1 }), false);
  assert.equal(isFullTunnelPass({ ...pass('a'), egress_ip: 'unknown' }), false);
  assert.equal(isFullTunnelPass({ ...pass('a'), https: false }), false);
});

test('Cloud state adds only independently rechecked candidates and preserves failed evidence', () => {
  const state = mergeCloudProbeState(null, [candidate('a'), candidate('b')], [pass('a'), pass('b')], [pass('a'), fail('b')]);
  assert.deepEqual(state.verified.map((item) => item.fingerprint), ['a']);
  assert.equal(state.evidence.length, 2);
  const retry = mergeCloudProbeState(state, [], [fail('a')], []);
  assert.equal(selectCloudProbeBatch(retry)[0].fingerprint, 'a');
});

test('Cloud batches contain fresh candidates and failed verified identities exactly once', () => {
  const state = mergeCloudProbeState(null, [candidate('a'), candidate('b')], [pass('a'), fail('b')], [pass('a')]);
  assert.deepEqual(selectCloudProbeBatch(state).map((item) => item.fingerprint), ['a', 'b']);
  const failed = mergeCloudProbeState(state, [], [fail('a')], []);
  assert.deepEqual(selectCloudProbeBatch(failed).map((item) => item.fingerprint), ['a', 'b']);
});

test('Cloud batches round robin sources and protocols instead of starving low-reuse nodes', () => {
  const candidates = Array.from({ length: 20 }, (_, index) => ({
    ...candidate(`node-${index}`),
    proxyDict: { type: index < 16 ? 'vmess' : 'http' },
    observed_repositories: [index < 16 ? 'popular' : index < 18 ? 'source-a' : 'source-b'],
  }));
  const state = mergeCloudProbeState(null, candidates, [], []);
  const selected = selectCloudProbeBatch(state, 6);
  assert.deepEqual(selected.map((item) => item.observed_repositories[0]), ['popular', 'source-a', 'source-b', 'popular', 'source-a', 'source-b']);
  assert.equal(selected.filter((item) => item.proxyDict.type === 'http').length, 4);
});

test('Cloud batches refresh prior passes before adding fresh candidates', () => {
  const state = mergeCloudProbeState(null, [candidate('a'), candidate('b')], [pass('a'), pass('b')], [pass('a'), pass('b')]);
  assert.deepEqual(selectCloudProbeBatch(state).map((item) => item.fingerprint), ['a', 'b']);
});

test('Cloud final selection requires exactly 100 currently passing identities', () => {
  const candidates = Array.from({ length: 101 }, (_, index) => candidate(`node-${index}`));
  const results = candidates.map((item, index) => pass(item.fingerprint, `203.0.113.${index + 1}`));
  const state = mergeCloudProbeState(null, candidates, results, results);
  assert.equal(selectFinalCloudGroup(state).length, 100);
  const short = mergeCloudProbeState(null, candidates.slice(0, 99), results.slice(0, 99), results.slice(0, 99));
  assert.throws(() => selectFinalCloudGroup(short), /99 current passes; 100 required/);
});

test('Cloud final gate requires the same 100 identities to pass in one round', () => {
  const candidates = Array.from({ length: 100 }, (_, index) => candidate(`node-${index}`));
  const results = candidates.map((item, index) => pass(item.fingerprint, `203.0.113.${index + 1}`));
  assert.equal(requireFinalCloudPass({ results }, candidates), true);
  assert.throws(() => requireFinalCloudPass({ results: [results[0], ...results.slice(1).map(fail)] }, candidates), /1\/100/);
  assert.throws(() => requireFinalCloudPass({ results: results.slice(1) }, candidates), /99\/100/);
});
