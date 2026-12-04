import test from 'node:test';
import assert from 'node:assert/strict';

import {
  cnEndpointKey,
  cnProbeProtocolForProxy,
  probeFreePoolChinaReachability,
} from '../src/cn_probe.mjs';

function makeProbe(id, {
  type = 'vless',
  server = `${id}.example.com`,
  port = 443,
  egress_ip = '198.51.100.1',
  purityScore = 80,
  latency_ms = 200,
} = {}) {
  return {
    ok: true,
    egress_ip,
    connectivity_score: 100,
    latency_ms,
    purity: { score: purityScore, reasons: [] },
    meta: {
      fingerprint: `fp-${id}`,
      sourceName: id,
      proxyDict: { name: id, type, server, port },
    },
  };
}

function mockGlobalpingFetch(outcomesByTarget, { remainingStart = 250 } = {}) {
  let remaining = remainingStart;
  const createdRequests = [];
  const measurementById = new Map();
  let nextId = 1;

  const fetchImpl = async (url, init = {}) => {
    if (String(url).endsWith('/measurements') && init.method === 'POST') {
      const payload = JSON.parse(init.body);
      createdRequests.push(payload);
      const limit = payload.locations?.[0]?.limit || 2;
      if (remaining < limit) {
        return {
          ok: false,
          status: 429,
          headers: new Map([['x-ratelimit-remaining', '0']]),
          json: async () => ({ error: { message: 'Too Many Requests' } }),
        };
      }
      remaining -= limit;
      const id = `m-${nextId++}`;
      const key = `${payload.measurementOptions.protocol}:${payload.target}:${payload.measurementOptions.port || ''}`;
      measurementById.set(id, outcomesByTarget[key] || { reachable: false, latency: null });
      return {
        ok: true,
        status: 202,
        headers: new Map([['x-ratelimit-remaining', String(remaining)]]),
        json: async () => ({ id, probesCount: limit }),
      };
    }

    const id = String(url).split('/').pop();
    const outcome = measurementById.get(id);
    const results = outcome?.reachable
      ? [
        { probe: { city: 'Shanghai' }, result: { status: 'finished', stats: { rcv: 3, total: 3, avg: outcome.latency } } },
        { probe: { city: 'Wuhan' }, result: { status: 'finished', stats: { rcv: 0, total: 3, avg: null } } },
      ]
      : [
        { probe: { city: 'Shanghai' }, result: { status: 'finished', stats: { rcv: 0, total: 3, avg: null } } },
        { probe: { city: 'Wuhan' }, result: { status: 'finished', stats: { rcv: 0, total: 3, avg: null } } },
      ];
    return {
      ok: true,
      status: 200,
      headers: new Map(),
      json: async () => ({ id, status: 'finished', results }),
    };
  };

  return { fetchImpl, createdRequests };
}

test('CN probe chooses TCP for tunnel protocols and ICMP for UDP-only protocols', () => {
  assert.equal(cnProbeProtocolForProxy('vless'), 'TCP');
  assert.equal(cnProbeProtocolForProxy('vmess'), 'TCP');
  assert.equal(cnProbeProtocolForProxy('trojan'), 'TCP');
  assert.equal(cnProbeProtocolForProxy('ss'), 'TCP');
  assert.equal(cnProbeProtocolForProxy('hysteria2'), 'ICMP');
  assert.equal(cnProbeProtocolForProxy('hy2'), 'ICMP');
  assert.equal(cnProbeProtocolForProxy('tuic'), 'ICMP');
  assert.equal(cnEndpointKey({ type: 'vless', server: 'A.Example.COM', port: 443 }), 'tcp:a.example.com:443');
  assert.equal(cnEndpointKey({ type: 'hy2', server: 'B.Example.COM', port: 443 }), 'icmp:b.example.com');
});

test('CN probe deduplicates shared endpoints and classifies reachable vs blocked', async () => {
  const probes = [
    makeProbe('n1', { server: 'good.example.com', port: 443, purityScore: 90 }),
    makeProbe('n2', { server: 'good.example.com', port: 443, purityScore: 85 }),
    makeProbe('n3', { server: 'blocked.example.com', port: 8443, purityScore: 80 }),
    makeProbe('n4', { type: 'hysteria2', server: 'udp.example.com', port: 9443, purityScore: 75 }),
  ];

  const { fetchImpl, createdRequests } = mockGlobalpingFetch({
    'TCP:good.example.com:443': { reachable: true, latency: 42 },
    'TCP:blocked.example.com:8443': { reachable: false },
    'ICMP:udp.example.com:': { reachable: true, latency: 65 },
  });

  const { probes: enriched, summary } = await probeFreePoolChinaReachability(probes, {
    fetchImpl,
    concurrency: 2,
    pollIntervalMs: 1,
    pollTimeoutMs: 500,
  });

  assert.equal(createdRequests.length, 3, 'n1 and n2 share tcp:good.example.com:443 and must only be probed once');
  assert.equal(summary.unique_endpoints, 3);
  assert.equal(summary.checked_endpoints, 3);
  assert.equal(summary.reachable_endpoints, 2);
  assert.equal(summary.blocked_endpoints, 1);

  assert.equal(enriched[0].cn_probe.reachable, true);
  assert.equal(enriched[0].cn_probe.avg_latency_ms, 42);
  assert.equal(enriched[1].cn_probe.reachable, true);
  assert.equal(enriched[2].cn_probe.reachable, false);
  assert.equal(enriched[3].cn_probe.protocol, 'ICMP');
  assert.equal(enriched[3].cn_probe.reachable, true);
});

test('CN probe stops gracefully when API rate limit is exhausted', async () => {
  const probes = [
    makeProbe('high', { server: 'high.example.com', port: 443, purityScore: 95 }),
    makeProbe('low', { server: 'low.example.com', port: 443, purityScore: 20 }),
  ];

  const { fetchImpl, createdRequests } = mockGlobalpingFetch(
    { 'TCP:high.example.com:443': { reachable: true, latency: 30 } },
    { remainingStart: 2 },
  );

  const { probes: enriched, summary } = await probeFreePoolChinaReachability(probes, {
    fetchImpl,
    probeCount: 2,
    concurrency: 1,
    pollIntervalMs: 1,
    pollTimeoutMs: 500,
  });

  assert.equal(createdRequests.length, 1, 'must stop before sending requests once remaining credits < probeCount');
  assert.equal(summary.rate_limited, true);
  assert.equal(summary.reachable_endpoints, 1);
  assert.equal(enriched[0].cn_probe.reachable, true);
  assert.equal(enriched[1].cn_probe.checked, false);
  assert.equal(enriched[1].cn_probe.reason, 'rate_limited');
});
