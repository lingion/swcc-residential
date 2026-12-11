import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { ConfigValidator } from '../src/validator.mjs';
import {
  buildFreePoolConfig,
  collectFreePoolCandidates,
  countryLabel,
  fetchFreeFeedText,
  fillFreePool,
  normalizeFreeNode,
  normalizeFreePoolConfig,
  probeFreePool,
  scoreFreePurity,
  selectFreePoolPublishable,
  sharedEgressPenalty,
  summarizeFreePool,
} from '../src/free_pool.mjs';

function baseConfig(overrides = {}) {
  return {
    enabled: true,
    pool_size: 500,
    publish_size: 100,
    per_source_limit: 200,
    ...overrides,
  };
}

function clashSource(id, names) {
  return {
    proxies: names.map((name, index) => ({
      name,
      type: 'trojan',
      server: `${id}-${index}.example.com`,
      port: 443,
      password: `pw-${id}-${index}`,
      sni: 'example.com',
    })),
  };
}

test('Free pool config normalizes limits and rejects an oversized publish target', () => {
  const config = normalizeFreePoolConfig(baseConfig({
    sources: [{ id: 'a', url: 'https://a.example.com/sub' }],
  }));
  assert.equal(config.poolSize, 500);
  assert.equal(config.publishSize, 100);
  assert.equal(config.perSourceLimit, 200);
  assert.equal(config.connectivityMinTargets, 2);
  assert.equal(config.sources.length, 1);
  assert.equal(config.effectivePoolSize, 200);
  assert.equal(config.effectivePublishSize, 100);

  assert.throws(() => normalizeFreePoolConfig(baseConfig({
    publish_size: 600,
    pool_size: 500,
    sources: [{ id: 'a', url: 'https://a.example.com/sub' }],
  })), /publish_size cannot exceed pool_size/);

  assert.throws(() => normalizeFreePoolConfig({ enabled: true, sources: [] }), /at least one enabled source/);
  assert.equal(normalizeFreePoolConfig({ enabled: false, sources: [] }), null);
});

test('Free node normalization keeps real nodes and drops subscription metadata labels', () => {
  const good = normalizeFreeNode({
    name: 'HK-01 premium relay',
    type: 'trojan',
    server: 'hk.example.com',
    port: '443',
    password: 'secret',
  }, '[FREE-1]', 'source-1');
  assert.equal(good.valid, true);
  assert.equal(good.meta.proxyDict.port, 443);
  assert.equal(good.meta.proxyDict.udp, true);
  assert.ok(good.meta.fingerprint);

  for (const junk of ['剩余流量：100GB', '距离下次重置：30天', '套餐到期：2026-01-01', '官网 https://example.com']) {
    const result = normalizeFreeNode({
      name: junk,
      type: 'trojan',
      server: 'x.example.com',
      port: 443,
    }, '[FREE-1]', 'source-1');
    assert.equal(result.valid, false, `expected '${junk}' to be rejected`);
  }

  const noServer = normalizeFreeNode({ name: 'node', type: 'trojan', port: 443 }, '[FREE-1]', 'source-1');
  assert.equal(noServer.valid, false);
});

test('Free pool collection honours the per-source limit', async () => {
  const config = normalizeFreePoolConfig(baseConfig({
    pool_size: 6,
    publish_size: 6,
    per_source_limit: 3,
    sources: [
      { id: 'a', url: 'https://a.example.com/sub' },
      { id: 'b', url: 'https://b.example.com/sub' },
    ],
  }));

  const payloads = {
    'https://a.example.com/sub': JSON.stringify(clashSource('a', ['a1', 'a2', 'a3', 'a4', 'a5'])),
    'https://b.example.com/sub': JSON.stringify(clashSource('b', ['b1', 'b2', 'b3'])),
  };
  const fetchImpl = async (url) => payloads[url];

  const { candidates, perSource } = await collectFreePoolCandidates(config, { fetchImpl });
  assert.equal(candidates.length, 6);
  assert.equal(perSource.a.kept, 3);
  assert.equal(perSource.b.kept, 3);
});

test('Free feed fetch retries a transient reset without any proxy configured', async () => {
  const saved = {
    GNS_FREE_POOL_PROXY: process.env.GNS_FREE_POOL_PROXY,
    HTTPS_PROXY: process.env.HTTPS_PROXY,
    https_proxy: process.env.https_proxy,
  };
  delete process.env.GNS_FREE_POOL_PROXY;
  delete process.env.HTTPS_PROXY;
  delete process.env.https_proxy;
  let hits = 0;
  const payload = 'proxies:\n  - {name: live-node, type: trojan, server: a.example.com, port: 443, password: pw}\n';
  const server = http.createServer((req, res) => {
    hits += 1;
    if (hits === 1) {
      // Public feeds reset connections often; the first attempt dies mid-flight.
      req.socket.destroy();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/yaml' });
    res.end(payload);
  });
  try {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${server.address().port}/feed.yaml`;
    const text = await fetchFreeFeedText(url, false);
    assert.equal(text, payload, 'the retry after a transient reset must return the feed body');
    assert.ok(hits >= 2, 'the fetch must retry instead of failing on the first reset');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('Free feed fetch surfaces the real network error when no proxy is configured', async () => {
  const saved = {
    GNS_FREE_POOL_PROXY: process.env.GNS_FREE_POOL_PROXY,
    HTTPS_PROXY: process.env.HTTPS_PROXY,
    https_proxy: process.env.https_proxy,
  };
  delete process.env.GNS_FREE_POOL_PROXY;
  delete process.env.HTTPS_PROXY;
  delete process.env.https_proxy;
  try {
    // Port 9 (discard) on loopback refuses connections: the reported error must
    // describe the connection failure, never a proxy-construction failure.
    await assert.rejects(
      fetchFreeFeedText('http://127.0.0.1:9/feed.yaml', false),
      (err) => !/Proxy uri is mandatory/.test(err.message),
    );
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('Free pool fill interleaves live candidates from every source by delay', () => {
  const config = normalizeFreePoolConfig(baseConfig({
    pool_size: 4,
    publish_size: 4,
    per_source_limit: 10,
    sources: [
      { id: 'a', url: 'https://a.example.com/sub' },
      { id: 'b', url: 'https://b.example.com/sub' },
    ],
  }));
  const meta = (sourceId, fingerprint) => ({ sourceId, fingerprint });
  const screened = [
    { meta: meta('a', 'a1'), alive: true, delay_ms: 900 },
    { meta: meta('a', 'a2'), alive: true, delay_ms: 100 },
    { meta: meta('b', 'b1'), alive: true, delay_ms: 500 },
    { meta: meta('b', 'b2'), alive: false, delay_ms: null },
    { meta: meta('a', 'a3'), alive: true, delay_ms: 700 },
  ];
  const pool = fillFreePool(screened, config);
  assert.equal(pool.length, 4);
  assert.deepEqual(pool.map((entry) => entry.meta.fingerprint), ['a2', 'b1', 'a3', 'a1']);
});

test('Free pool collection survives a failing source', async () => {
  const config = normalizeFreePoolConfig(baseConfig({
    sources: [
      { id: 'ok', url: 'https://ok.example.com/sub' },
      { id: 'bad', url: 'https://bad.example.com/sub' },
    ],
  }));
  const fetchImpl = async (url) => {
    if (url.includes('bad')) throw new Error('HTTP 404');
    return JSON.stringify(clashSource('ok', ['n1']));
  };
  const { candidates, errors } = await collectFreePoolCandidates(config, { fetchImpl });
  assert.equal(candidates.length, 1);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].source, 'bad');
});

test('Free pool purity scoring rejects datacenter, proxy and Tor evidence', () => {
  const datacenter = scoreFreePurity({
    isp: 'GoCodeIT',
    as: 'AS835 GoCodeIT',
    datacenterMarker: 'as835',
    reverse: '23-246-184-30.ewr.static.as835.net',
  });
  assert.equal(datacenter.score, 0);
  assert.ok(datacenter.reasons.includes('asn:as835'));

  const tor = scoreFreePurity({ tor: true });
  assert.equal(tor.score, 0);
  assert.ok(tor.reasons.includes('tor'));

  const clean = scoreFreePurity({ isp: 'Comcast', as: 'AS7922 Comcast' });
  assert.equal(clean.score, 100);
  assert.deepEqual(clean.reasons, []);
});

test('Free pool selection drops excluded nodes, prefers purity and deduplicates egress IPs', () => {
  const probes = [
    {
      ok: true,
      egress_ip: '198.51.100.1',
      latency_ms: 100,
      connectivity_score: 100,
      purity: { score: 100, reasons: [], country_code: 'US' },
    },
    {
      ok: true,
      egress_ip: '198.51.100.2',
      latency_ms: 50,
      connectivity_score: 100,
      purity: { score: 100, reasons: [], country_code: 'JP' },
    },
    {
      ok: true,
      egress_ip: '198.51.100.3',
      latency_ms: 10,
      connectivity_score: 100,
      purity: { score: 0, reasons: ['asn:as835'], country_code: 'US' },
    },
    {
      ok: true,
      egress_ip: '198.51.100.4',
      latency_ms: 10,
      connectivity_score: 100,
      purity: { score: 0, reasons: ['tor'], country_code: 'DE' },
    },
    {
      ok: true,
      egress_ip: '198.51.100.1',
      latency_ms: 5,
      connectivity_score: 100,
      purity: { score: 100, reasons: [], country_code: 'US' },
    },
    { ok: false, egress_ip: null, latency_ms: 900, purity: null },
  ];

  const selected = selectFreePoolPublishable(probes, 10, { excludeReasons: ['tor'] });
  const ips = selected.map((probe) => probe.egress_ip);
  // A datacenter ASN marker only lowers the purity score. Free feeds are
  // hosted in datacenters by nature, so rejecting on the marker would starve
  // the published set and collapse it to a fraction of the publish target.
  assert.ok(ips.includes('198.51.100.3'));
  // It still ranks behind a clean node.
  assert.equal(ips.indexOf('198.51.100.3'), 2);
  // Tor is rejected on principle.
  assert.ok(!ips.includes('198.51.100.4'));
  // The default keeps one node per egress IP.
  assert.equal(new Set(ips).size, ips.length);
  assert.equal(ips[0], '198.51.100.1');
  assert.equal(ips[1], '198.51.100.2');
});

test('Free pool selection covers distinct egress IPs first, then fills up', () => {
  const probes = [];
  for (let index = 0; index < 5; index += 1) {
    probes.push({ ok: true, egress_ip: '198.51.100.1', latency_ms: index, connectivity_score: 100, purity: { score: 90, reasons: [], country_code: 'US' } });
    probes.push({ ok: true, egress_ip: '198.51.100.2', latency_ms: index, connectivity_score: 100, purity: { score: 90, reasons: [], country_code: 'JP' } });
  }
  const selected = selectFreePoolPublishable(probes, 10, { maxPerEgress: 2 });
  assert.equal(selected.length, 4);
  const ips = selected.map((probe) => probe.egress_ip);
  // Both exits are represented before any exit is duplicated.
  assert.equal(new Set(ips).size, 2);
  assert.equal(ips.filter((ip) => ip === '198.51.100.1').length, 2);
  assert.equal(ips.filter((ip) => ip === '198.51.100.2').length, 2);
});

test('Free pool per-egress cap is read from the normalized config', () => {
  const config = normalizeFreePoolConfig(baseConfig({
    publish_size: 50,
    pool_size: 50,
    max_per_egress: 4,
    sources: [{ id: 'a', url: 'https://a.example.com/sub' }],
  }));
  assert.equal(config.maxPerEgress, 4);

  const probes = [];
  for (let index = 0; index < 10; index += 1) {
    probes.push({
      ok: true,
      egress_ip: '198.51.100.1',
      latency_ms: index,
      connectivity_score: 100,
      purity: { score: 90, reasons: [], country_code: 'US' },
    });
  }
  const selected = selectFreePoolPublishable(probes, 50, config);
  assert.equal(selected.length, 4);
});

test('Free pool selection keeps datacenter-hosted nodes but ranks them lower', () => {
  const probes = [
    { ok: true, egress_ip: '198.51.100.1', latency_ms: 10, connectivity_score: 100, purity: { score: 90, reasons: [], country_code: 'US' } },
    { ok: true, egress_ip: '198.51.100.2', latency_ms: 10, connectivity_score: 100, purity: { score: 50, reasons: ['hosting'], country_code: 'DE' } },
  ];
  const selected = selectFreePoolPublishable(probes, 10, { excludeReasons: ['tor'] });
  assert.equal(selected.length, 2);
  assert.equal(selected[0].egress_ip, '198.51.100.1');
});

test('Free pool selection honours the publish limit', () => {
  const probes = Array.from({ length: 20 }, (_, index) => ({
    ok: true,
    egress_ip: `203.0.113.${index + 1}`,
    latency_ms: 100 + index,
    connectivity_score: 100,
    purity: { score: 100 - index, reasons: [], country_code: 'US' },
  }));
  assert.equal(selectFreePoolPublishable(probes, 10, {}).length, 10);
});

test('Free pool config builds an isolated Clash profile with valid structure', () => {
  const selected = [
    {
      ok: true,
      egress_ip: '198.51.100.10',
      latency_ms: 120,
      purity: { score: 90, reasons: [], country_code: 'US' },
      meta: {
        sourceName: '[FREE-1] node',
        proxyDict: {
          name: '[FREE-1] node',
          type: 'trojan',
          server: 'us.example.com',
          port: 443,
          password: 'pw',
        },
      },
    },
    {
      ok: true,
      egress_ip: '198.51.100.20',
      latency_ms: 220,
      purity: { score: 80, reasons: [], country_code: 'JP' },
      meta: {
        sourceName: '[FREE-2] node',
        proxyDict: {
          name: '[FREE-2] node',
          type: 'vmess',
          server: 'jp.example.com',
          port: 443,
          uuid: '11111111-2222-3333-4444-555555555555',
          alterId: 0,
          cipher: 'auto',
        },
      },
    },
  ];

  const config = buildFreePoolConfig(selected);
  assert.equal(config.proxies.length, 2);
  assert.equal(ConfigValidator.validateStructure(config).length, 0);

  const groupNames = config['proxy-groups'].map((group) => group.name);
  assert.ok(groupNames.includes('免费节点选择'));
  assert.ok(groupNames.includes('免费节点-自动选择'));
  assert.ok(groupNames.includes('免费节点-故障转移'));
  assert.ok(groupNames.some((name) => name.includes('美国')));
  assert.ok(groupNames.some((name) => name.includes('日本')));
  assert.ok(!groupNames.some((name) => name.includes('家宽')));

  const relay = config['proxy-groups'].find((group) => group.name === '免费节点-中转');
  assert.ok(relay);
  assert.ok(!relay.proxies.includes('DIRECT'));

  const matchRule = config.rules.find((rule) => rule.startsWith('MATCH,'));
  assert.equal(matchRule, 'MATCH,免费节点选择');
});

test('Free pool summary reports pool, publish and region counts', () => {
  const config = normalizeFreePoolConfig(baseConfig({
    sources: [{ id: 'a', url: 'https://a.example.com/sub' }],
  }));
  const candidates = [{ fingerprint: 'x' }, { fingerprint: 'y' }];
  const probes = [
    { ok: true, egress_ip: '198.51.100.1', purity: { score: 90, country_code: 'US' } },
    { ok: false, egress_ip: null },
  ];
  const selected = [probes[0]];
  const summary = summarizeFreePool(config, candidates, probes, selected);
  assert.equal(summary.pool_size, 2);
  assert.equal(summary.pool_target, 500);
  assert.equal(summary.passed, 1);
  assert.equal(summary.published, 1);
  assert.equal(summary.publish_target, 100);
  assert.deepEqual(summary.regions, ['US']);
  assert.equal(summary.region_count, 1);
});

test('Free pool country labels fall back to the raw code', () => {
  assert.equal(countryLabel('US'), '美国');
  assert.equal(countryLabel('jp'), '日本');
  assert.equal(countryLabel('ZZ'), 'ZZ');
  assert.equal(countryLabel(''), '未知地区');
});

test('Free pool shared-egress penalty is logarithmic and capped', () => {
  assert.equal(sharedEgressPenalty(1), 0);
  assert.ok(sharedEgressPenalty(2) > 0);
  assert.ok(sharedEgressPenalty(32) > sharedEgressPenalty(4));
  assert.equal(sharedEgressPenalty(10000), 30);
});

test('Free pool probing uses a fresh proxy agent per node', async () => {
  // Undici keeps pooled connections alive, and a pooled connection still
  // carries the tunnel of the node that opened it. Reusing one agent across
  // nodes made every probe report the previous node's egress IP, so a pool of
  // hundreds of nodes collapsed onto a handful of exits and the published set
  // never reached the publish target.
  const agents = [];
  const closed = [];
  const probed = [];
  const poolEntries = ['a', 'b', 'c'].map((id, index) => ({
    delay_ms: index,
    meta: {
      fingerprint: id,
      sourceId: 'src',
      proxyDict: { name: id, type: 'trojan', server: `${id}.example.com`, port: 443 },
    },
  }));

  const results = await probeFreePool(
    {
      enabled: true,
      sources: [{ id: 'src' }],
      probeTargets: [],
      connectivityMinTargets: 1,
      probeTimeoutMs: 1000,
    },
    poolEntries,
    {
      mihomoBin: '/usr/bin/true',
      concurrency: 1,
      attempts: 1,
      startMihomo: async () => ({ kill: () => {}, exitCode: 0, killed: false }),
      selectProxy: async () => {},
      createProbeAgent: () => {
        const agent = { id: agents.length };
        agents.push(agent);
        return {
          id: agent.id,
          close: async () => {
            closed.push(agent.id);
          },
        };
      },
      probeNode: async (_config, agent) => {
        probed.push(agent.id);
        return { ok: true, egress_ip: `198.51.100.${agent.id + 1}` };
      },
    },
  );

  // Every node gets its own agent, and the previous agent is closed first.
  assert.equal(agents.length, 3);
  assert.deepEqual(probed, [0, 1, 2]);
  // The first two agents are closed when the next node is probed; the last
  // one is closed when the shard finishes.
  assert.deepEqual(closed, [0, 1, 2]);
  // Each node therefore reports its own egress IP.
  assert.deepEqual(results.map((item) => item.egress_ip), [
    '198.51.100.1',
    '198.51.100.2',
    '198.51.100.3',
  ]);
});

test('Free pool selection drops China-blocked nodes and prefers lower China latency', () => {
  const makeCandidate = (id, egress_ip, cn_probe, score = 80) => ({
    ok: true,
    egress_ip,
    connectivity_score: 100,
    latency_ms: 100,
    purity: { score, reasons: [] },
    cn_probe,
    meta: {
      sourceName: id,
      proxyDict: { name: id, type: 'vless', server: `${id}.example.com`, port: 443 },
    },
  });

  const probes = [
    makeCandidate('blocked', '1.1.1.1', { checked: true, reachable: false, avg_latency_ms: null }, 100),
    makeCandidate('slow-cn', '2.2.2.2', { checked: true, reachable: true, avg_latency_ms: 180 }, 80),
    makeCandidate('fast-cn', '3.3.3.3', { checked: true, reachable: true, avg_latency_ms: 45 }, 80),
    makeCandidate('unchecked', '4.4.4.4', { checked: false, reachable: null, reason: 'rate_limited' }, 95),
  ];

  const strictSelected = selectFreePoolPublishable(probes, 10, { cnRequireReachable: true });
  assert.deepEqual(strictSelected.map((p) => p.meta.sourceName), ['fast-cn', 'slow-cn']);

  // If the CN probing API failed completely (no candidate got checked=true),
  // selection degrades gracefully instead of emptying the subscription.
  const noSignalProbes = [
    makeCandidate('a', '5.5.5.5', { checked: false, reachable: null, error: 'api_timeout' }, 90),
    makeCandidate('b', '6.6.6.6', { checked: false, reachable: null, error: 'api_timeout' }, 70),
  ];
  const degraded = selectFreePoolPublishable(noSignalProbes, 10, { cnRequireReachable: true });
  assert.deepEqual(degraded.map((p) => p.meta.sourceName), ['a', 'b']);
});

test('Free pool config attaches standard residential exits via free relay and excludes premium exits', () => {
  const selected = [
    {
      ok: true,
      egress_ip: '203.0.113.10',
      purity: { score: 80, country_code: 'JP', reasons: [] },
      meta: {
        sourceName: 'free-jp',
        proxyDict: { name: 'free-jp', type: 'trojan', server: 'jp.example.com', port: 443, password: 'pw' },
      },
    },
  ];
  const config = buildFreePoolConfig(selected, {
    standardExits: [
      { id: 'std-us', host: 'us.home.example', port: 7149, tier: 'standard', region: 'US', scheme: 'https' },
      { id: 'std-jp', host: 'jp.home.example', port: 7149, tier: 'standard', region: 'JP', scheme: 'https' },
      { id: 'prem-us', host: 'prem.home.example', port: 8080, tier: 'premium', region: 'US', scheme: 'http', username: 'u', secret: 'p' },
    ],
  });

  assert.deepEqual(ConfigValidator.validateStructure(config), []);
  const proxyNames = config.proxies.map((p) => p.name);
  assert.ok(proxyNames.includes('家宽-std-us'));
  assert.ok(proxyNames.includes('家宽-std-jp'));
  assert.ok(!proxyNames.includes('家宽-prem-us'), 'premium exit must never be attached to free subscription');

  const stdHome = config.proxies.find((p) => p.name === '家宽-std-us');
  assert.equal(stdHome['dialer-proxy'], '免费节点-中转');
  assert.equal(stdHome.udp, false);

  const freeRelay = config['proxy-groups'].find((g) => g.name === '免费节点-中转');
  assert.equal(freeRelay.type, 'url-test');
  assert.equal(freeRelay.proxies.length, 1);
  assert.ok(freeRelay.proxies[0].startsWith('免费-'));

  const selector = config['proxy-groups'].find((g) => g.name === '免费节点选择');
  assert.equal(selector.proxies[0], '家宽-标准-自动', 'standard residential auto group should be the default choice');
});

test('Free pool DNS resolves foreign names through proxies and mainland names domestically', () => {
  // Plain UDP resolvers (1.1.1.1/8.8.8.8) from mainland China return poisoned
  // answers for blocked domains. The free subscription targets the same
  // mainland clients as the main one, so it must follow the main profile's
  // DNS contract: foreign names via proxied DoH, mainland names real-IP.
  const selected = [{
    ok: true,
    egress_ip: '203.0.113.10',
    purity: { score: 80, country_code: 'JP', reasons: [] },
    meta: {
      sourceName: 'free-jp',
      proxyDict: { name: 'free-jp', type: 'trojan', server: 'jp.example.com', port: 443, password: 'pw' },
    },
  }];
  const config = buildFreePoolConfig(selected);
  const dns = config.dns;
  assert.equal(dns['respect-rules'], true, 'foreign DNS queries must follow the routing rules through the proxy');
  assert.ok(
    dns.nameserver.every((server) => String(server).startsWith('https://')),
    'nameserver must be DoH so queries can ride the proxy tunnel',
  );
  assert.ok(
    !dns.nameserver.some((server) => /doh\.pub|223\.5\.5\.5|119\.29\.29\.29/.test(String(server))),
    'nameserver must not contain domestic resolvers that win the race with poisoned answers',
  );
  assert.ok(Array.isArray(dns['proxy-server-nameserver']) && dns['proxy-server-nameserver'].length > 0);
  assert.ok(Array.isArray(dns['direct-nameserver']) && dns['direct-nameserver'].length > 0);
  assert.ok(dns['fake-ip-filter'].includes('geosite:cn'), 'mainland domains must resolve to real IPs');
});

test('Free pool home-exit groups use the relaxed anti-flap interval and tolerance', () => {
  // The residential edition deliberately relaxed the home-exit auto groups to
  // interval 600s / tolerance 250ms (commit 2447929) because home broadband
  // latency naturally fluctuates; the free subscription attaches the same
  // exits and must not reintroduce the churny 300s/50ms defaults.
  const selected = [{
    ok: true,
    egress_ip: '203.0.113.10',
    purity: { score: 80, country_code: 'JP', reasons: [] },
    meta: {
      sourceName: 'free-jp',
      proxyDict: { name: 'free-jp', type: 'trojan', server: 'jp.example.com', port: 443, password: 'pw' },
    },
  }];
  const config = buildFreePoolConfig(selected, {
    standardExits: [
      { id: 'std-us', host: 'us.home.example', port: 7149, tier: 'standard', region: 'US', scheme: 'https' },
      { id: 'std-jp', host: 'jp.home.example', port: 7149, tier: 'standard', region: 'JP', scheme: 'https' },
    ],
  });
  const homeGroups = config['proxy-groups'].filter((g) => g.name.startsWith('家宽-'));
  assert.ok(homeGroups.length >= 3, 'two region groups plus the standard top group');
  for (const group of homeGroups) {
    assert.equal(group.interval, 600, `group ${group.name} must health-check every 600s`);
    assert.equal(group.tolerance, 250, `group ${group.name} must tolerate 250ms of natural jitter`);
  }
});
