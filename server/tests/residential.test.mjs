import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { GroupBuilder } from '../src/groups.mjs';
import { SingBoxBuilder } from '../src/singbox.mjs';
import { ConfigValidator } from '../src/validator.mjs';
import { Storage } from '../src/storage.mjs';
import { Orchestrator } from '../src/orchestrator.mjs';
import {
  applyMihomoResidential,
  applySingBoxResidential,
  normalizeResidentialConfig,
  summarizeResidential,
} from '../src/residential.mjs';

function probedNode(overrides = {}) {
  return {
    success: true,
    egress_ip: '1.2.3.4',
    country_code: 'US',
    city: 'LosAngeles',
    asn: 64500,
    facility_name: 'HomeISP',
    facility_confidence: 'B',
    gemini_status: 'PASS',
    antigravity_tier: 'STRICT',
    gemini_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'STRICT',
    gpt_tier: 'STRICT',
    meta: {
      proxyDict: {
        name: 'relay',
        type: 'trojan',
        server: 'relay.example.com',
        port: 443,
        password: 'relay-password',
      },
    },
    ...overrides,
  };
}

function residentialConfig() {
  return normalizeResidentialConfig({
    enabled: true,
    relay_group: '中转-测速',
    exits: [
      {
        id: '01',
        host: 'home-one.example.com',
        port: 12345,
        username: 'user',
        password: 'secret-one',
        expected_ip: '74.1.97.129',
      },
      {
        id: '02',
        host: 'home-two.example.com',
        port: 12345,
        username: 'user',
        password: 'secret-two',
        expected_ip: '74.1.97.130',
      },
    ],
    groups: {
      GPT: ['01'],
      Gemini: ['02'],
      '漏网之鱼': ['01'],
    },
  });
}

const passedProbes = [
  { id: '01', ok: true, egress_ip: '74.1.97.129', latency_ms: 20 },
  { id: '02', ok: true, egress_ip: '74.1.97.130', latency_ms: 30 },
];

test('Residential config keeps credentials out of status and rejects incomplete exits', () => {
  const config = residentialConfig();
  const status = summarizeResidential(config, passedProbes);
  assert.equal(status.passed_exits, 2);
  assert.equal(status.groups.GPT[0], '01');
  assert.ok(!JSON.stringify(status).includes('secret-one'));
  assert.ok(!JSON.stringify(status).includes('secret-two'));

  assert.throws(() => normalizeResidentialConfig({
    exits: [{ id: '01', host: 'home.example.com', port: 12345, username: 'user' }],
  }), /incomplete credentials/);
});

test('Mihomo residential mode chains home exits through the relay test group and preserves legacy fallback', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const output = applyMihomoResidential(config, {
    residential: residentialConfig(),
    probes: passedProbes,
  });

  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);
  const home = output.proxies.find((proxy) => proxy.name === '家宽-01');
  assert.equal(home.type, 'http');
  assert.equal(home['dialer-proxy'], '中转-测速');
  assert.equal(home.udp, false);
  assert.equal(byName('中转-测速').type, 'url-test');
  assert.ok(!byName('中转-测速').proxies.includes('家宽-01'));

  assert.equal(byName('GPT').proxies[0], '家宽-GPT-保底');
  assert.deepEqual(byName('家宽-GPT').proxies, ['家宽-01']);
  assert.deepEqual(byName('家宽-GPT-保底').proxies.slice(0, 2), ['家宽-GPT', 'GPT-严选自动']);
  assert.equal(byName('家宽-GPT-保底')['expected-status'], '401');
  assert.equal(byName('家宽-GPT-保底').lazy, false);

  assert.equal(byName('Gemini').proxies[0], '家宽-Gemini-保底');
  assert.deepEqual(byName('家宽-Gemini').proxies, ['家宽-02']);
  assert.equal(byName('家宽-Gemini-保底').url, 'https://www.gstatic.com/generate_204');

  assert.equal(byName('漏网之鱼').proxies[0], '家宽-漏网之鱼-保底');
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo residential mode leaves legacy groups untouched when every mapped home probe fails', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const beforeGpt = structuredClone(config['proxy-groups'].find((group) => group.name === 'GPT'));
  const failed = [
    { id: '01', ok: false, error: 'timeout' },
    { id: '02', ok: false, error: 'timeout' },
  ];
  const output = applyMihomoResidential(config, {
    residential: residentialConfig(),
    probes: failed,
  });

  assert.deepEqual(output['proxy-groups'].find((group) => group.name === 'GPT'), beforeGpt);
  assert.ok(!output.proxies.some((proxy) => proxy.name.startsWith('家宽-')));
  assert.ok(!output['proxy-groups'].some((group) => group.name.startsWith('家宽-')));
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('sing-box residential mode adds HTTP detours, home groups, and automatic legacy fallback', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  const output = applySingBoxResidential(config, {
    residential: residentialConfig(),
    probes: passedProbes,
  });

  const byTag = (tag) => output.outbounds.find((outbound) => outbound.tag === tag);
  assert.equal(byTag('家宽-01').type, 'http');
  assert.equal(byTag('家宽-01').detour, '中转-测速');
  assert.equal(byTag('家宽-01').username, 'user');
  assert.equal(byTag('中转-测速').type, 'urltest');

  assert.equal(byTag('GPT').default, '家宽-GPT-保底');
  assert.deepEqual(byTag('家宽-GPT').outbounds, ['家宽-01']);
  assert.deepEqual(byTag('家宽-GPT-保底').outbounds.slice(0, 2), ['家宽-GPT', 'GPT-严选自动']);
  assert.equal(byTag('Gemini').default, '家宽-Gemini-保底');
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('sing-box residential mode rebuilds an empty hard pool route around the home fallback', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode({
    antigravity_tier: 'FAIL',
    gemini_tier: 'FAIL',
    google_tier: 'FAIL',
    claude_tier: 'FAIL',
    gpt_tier: 'FAIL',
  })]);
  assert.ok(!config.outbounds.some((outbound) => outbound.tag === 'AntiGravity'));

  const output = applySingBoxResidential(config, {
    residential: normalizeResidentialConfig({
      exits: [{
        id: '01',
        host: 'home.example.com',
        port: 12345,
        username: 'user',
        password: 'secret',
      }],
      groups: { AntiGravity: ['01'] },
    }),
    probes: [{ id: '01', ok: true, egress_ip: '74.1.97.129', latency_ms: 20 }],
  });

  const anti = output.outbounds.find((outbound) => outbound.tag === 'AntiGravity');
  assert.ok(anti);
  assert.deepEqual(anti.outbounds, ['家宽-AntiGravity']);
  const rule = output.route.rules.find((item) => (item.domain_suffix || []).includes('cloudaicompanion.googleapis.com'));
  assert.equal(rule.outbound, 'AntiGravity');
  assert.equal(rule.action, undefined);
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('Orchestrator applies residential groups to both generated formats and reports screened exits', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gns-residential-test-'));
  try {
    const storage = new Storage(path.join(tmpDir, 'state.sqlite3'));
    const fetcher = {
      async fetchAll() {
        return [{
          sourceId: 'local',
          prefix: '[T]',
          type: 'clash_proxies',
          data: [{
            name: 'relay',
            type: 'trojan',
            server: 'relay.example.com',
            port: 443,
            password: 'relay-password',
          }],
        }];
      },
    };
    const probeRunner = {
      async probeAllNodes(metas) {
        return metas.map((meta) => ({
          ...probedNode(),
          meta,
        }));
      },
    };
    const orchestrator = new Orchestrator({
      fetcher,
      probeRunner,
      storage,
      mihomoBin: null,
      singboxBin: null,
      geodataDir: tmpDir,
      settings: { cache: { upstream_ttl_seconds: 60 }, ads: {} },
      residential: residentialConfig(),
      residentialProber: async () => passedProbes,
    });

    const result = await orchestrator.generateSubscription({ forceRefresh: true });
    assert.ok(result.yaml.includes('name: 家宽-GPT-保底'));
    assert.ok(result.yaml.includes('dialer-proxy: 中转-测速'));
    assert.ok(result.singbox.includes('"tag": "家宽-GPT-保底"'));
    assert.ok(result.singbox.includes('"detour": "中转-测速"'));
    assert.equal(result.meta.residential.passed_exits, 2);
    assert.equal(result.meta.residential.configured_exits, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
