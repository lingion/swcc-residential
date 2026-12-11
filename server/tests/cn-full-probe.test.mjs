import test from 'node:test';
import assert from 'node:assert/strict';
import { mergeFreePoolCnProbes, probeFreePoolFullTunnel } from '../src/cn_full_probe.mjs';
import { buildFreePoolConfig, selectFreePoolPublishable } from '../src/free_pool.mjs';

const probe = (id) => ({
  ok: true,
  egress_ip: '198.51.100.1',
  meta: { fingerprint: id, sourceName: id, proxyDict: { name: id, server: `${id}.example.com`, port: 443, type: 'vless' } },
});

test('Mainland results join every candidate fingerprint and retain failed evidence', () => {
  const candidates = [probe('one'), probe('two')];
  const { probes, summary } = mergeFreePoolCnProbes(candidates, {
    generated_at: '2026-12-10T08:00:00.000Z',
    device: 'huawei-test',
    network: 'china-wifi',
    results: [
      { fingerprint: 'one', checked: true, ok: true, https: true, stable_passes: 2, egress_ip: '203.0.113.1', delay_ms: 800 },
      { fingerprint: 'two', checked: true, ok: false, https: false, egress_ip: '203.0.113.2', error: 'fixed_body_mismatch' },
    ],
  }, { now: new Date('2026-12-10T08:01:00.000Z') });
  assert.equal(probes.length, 2);
  assert.equal(probes[0].ok, true);
  assert.equal(probes[0].egress_ip, '203.0.113.1');
  assert.equal(probes[1].ok, false);
  assert.equal(probes[1].cn_full_probe.https, false);
  assert.equal(summary.candidates, 2);
  assert.equal(summary.checked, 2);
  assert.equal(summary.passed, 1);
  assert.equal(summary.missing, 0);
  const config = buildFreePoolConfig(probes.filter((item) => item.ok));
  assert.equal(config.proxies[0].name.startsWith('免费-'), true);
});

test('Stale, incomplete and unverifiable mainland results cannot publish candidates', () => {
  assert.throws(() => mergeFreePoolCnProbes([probe('one')], {
    generated_at: '2026-12-09T00:00:00.000Z',
    results: [{ fingerprint: 'one', checked: true, ok: true, https: true, egress_ip: '203.0.113.1' }],
  }, { now: new Date('2026-12-10T08:00:00.000Z') }), /stale/);
  assert.throws(() => mergeFreePoolCnProbes([probe('one')], {
    generated_at: '2026-12-10T08:00:00.000Z', results: [],
  }, { now: new Date('2026-12-10T08:01:00.000Z') }), /uncovered/);
  assert.throws(() => mergeFreePoolCnProbes([probe('one')], {
    generated_at: '2026-12-10T08:00:00.000Z',
    results: [{ fingerprint: 'one', checked: true, ok: true, egress_ip: '203.0.113.1' }],
  }, { now: new Date('2026-12-10T08:01:00.000Z') }), /HTTPS/);
});

test('Malformed evidence reports the joined fingerprint even without nested metadata', () => {
  assert.throws(() => mergeFreePoolCnProbes([{ fingerprint: 'plain' }], {
    generated_at: '2026-12-10T08:00:00.000Z',
    results: [{ fingerprint: 'plain', checked: true, ok: true, https: false }],
  }, { now: new Date('2026-12-10T08:01:00.000Z') }), /plain lacks stable HTTPS/);
});

test('A single transient pass is rejected by the publication merger', () => {
  assert.throws(() => mergeFreePoolCnProbes([probe('one')], {
    generated_at: '2026-12-10T08:00:00.000Z',
    results: [{ fingerprint: 'one', checked: true, ok: true, https: true, stable_passes: 1, egress_ip: '203.0.113.1' }],
  }, { now: new Date('2026-12-10T08:01:00.000Z') }), /stable/);
});

test('Verified mainland nodes use CDN intelligence for ranking rather than a second connectivity rejection', () => {
  const verified = { checked: true, ok: true, https: true, stable_passes: 2, egress_ip: '203.0.113.1' };
  const rows = [
    { ...probe('cdn'), cn_full_probe: verified, purity: { score: 30, reasons: ['cdn_or_anycast'] } },
    { ...probe('direct'), cn_full_probe: { ...verified, egress_ip: '203.0.113.2' }, egress_ip: '203.0.113.2', purity: { score: 80, reasons: [] } },
  ];
  assert.deepEqual(selectFreePoolPublishable(rows, 2, { cnFullProbeRequired: true }).map((row) => row.meta.sourceName), ['direct', 'cdn']);
  const tor = { ...probe('tor'), cn_full_probe: verified, purity: { score: 10, reasons: ['tor'] } };
  assert.equal(selectFreePoolPublishable([tor], 1, { cnFullProbeRequired: true }).length, 0);
});

test('Full tunnel probe records proxy egress and fixed HTTPS body from the device forwarder', async () => {
  const row = await probeFreePoolFullTunnel({ ...probe('one'), name: 'probe-one' }, {
    device: 'XPL-test',
    selectProxy: async () => {},
    fetchEgressIp: async () => '203.0.113.8',
    fetchHttps: async () => ({ status: 200, body: '{"verifiable_password_authentication":true}' }),
  });
  assert.equal(row.fingerprint, 'one');
  assert.equal(row.device, 'XPL-test');
  assert.equal(row.ok, true);
  assert.equal(row.https, true);
  assert.equal(row.egress_ip, '203.0.113.8');
});
