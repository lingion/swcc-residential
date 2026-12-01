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

function exit(id, ip, tier, region) {
  return {
    id,
    host: `${tier}-${id}.example.com`,
    port: 12345,
    username: 'user',
    password: `secret-${id}`,
    expected_ip: ip,
    tier,
    region,
  };
}

const premiumExits = [
  exit('129', '74.1.97.129', 'premium', 'US'),
  exit('130', '74.1.97.130', 'premium', 'US'),
];

const standardExits = [
  exit('jp-01', '198.51.100.1', 'standard', 'JP'),
  exit('jp-02', '198.51.100.2', 'standard', 'JP'),
  exit('gb-01', '203.0.113.1', 'standard', 'GB'),
];

function residentialConfig({ premium = premiumExits, standard = standardExits, premiumServices, standardServices } = {}) {
  return normalizeResidentialConfig({
    enabled: true,
    relay_group: '中转-测速',
    exits: [...premium, ...standard],
    premium_services: premiumServices || ['AntiGravity', 'Gemini', 'Claude', 'GPT', 'Linux.do'],
    standard_services: standardServices || ['Google', '微软', 'Apple', 'AI-Other', 'YouTube', 'Telegram', 'GitHub', '漏网之鱼'],
  });
}

function allPassed(exits) {
  return exits.map((e) => ({ id: e.id, ok: true, egress_ip: e.expected_ip, latency_ms: 20 }));
}

test('Residential config validates tiers, keeps credentials out of status, rejects incomplete exits', () => {
  const config = residentialConfig();
  assert.equal(config.exits.length, 5);
  assert.equal(config.exits.filter((e) => e.tier === 'premium').length, 2);
  assert.equal(config.exits.filter((e) => e.tier === 'standard').length, 3);

  const status = summarizeResidential(config, allPassed([...premiumExits, ...standardExits]));
  assert.equal(status.passed_exits, 5);
  assert.ok(status.premium_services.includes('Linux.do'));
  assert.ok(!JSON.stringify(status).includes('secret-129'));
  assert.ok(!JSON.stringify(status).includes('secret-jp-01'));

  assert.throws(() => normalizeResidentialConfig({
    exits: [{ id: '01', host: 'home.example.com', port: 12345, username: 'user' }],
  }), /incomplete credentials/);
  assert.throws(() => normalizeResidentialConfig({
    exits: [{ ...exit('01', '1.2.3.4', 'ultra', 'US') }],
  }), /invalid tier/);
});

test('Mihomo builds premium/standard tier groups, nested region auto-selection, and per-service fallback', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const output = applyMihomoResidential(config, {
    residential: residentialConfig(),
    probes: allPassed([...premiumExits, ...standardExits]),
  });

  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);

  const premiumHome = output.proxies.find((proxy) => proxy.name === '家宽-129');
  assert.equal(premiumHome.type, 'http');
  assert.equal(premiumHome['dialer-proxy'], '中转-测速');
  assert.equal(premiumHome.udp, false);
  assert.equal(byName('中转-测速').type, 'url-test');
  assert.ok(!byName('中转-测速').proxies.includes('家宽-129'));

  // Premium: single region (US) -> the region group IS the tier top, no extra wrapper.
  assert.deepEqual(byName('家宽-美国高级-自动').proxies, ['家宽-129', '家宽-130']);
  assert.ok(!byName('家宽-高级-自动'), 'single-region premium tier must not add a redundant wrapper');

  // Standard: multi-region -> one url-test per region, plus a top url-test over the region winners.
  assert.deepEqual(byName('家宽-日本标准-自动').proxies, ['家宽-jp-01', '家宽-jp-02']);
  assert.deepEqual(byName('家宽-英国标准-自动').proxies, ['家宽-gb-01']);
  assert.deepEqual(byName('家宽-标准-自动').proxies.sort(), ['家宽-日本标准-自动', '家宽-英国标准-自动'].sort());

  // Premium-only service: pool = premium top, then legacy members.
  assert.equal(byName('GPT').proxies[0], '家宽-GPT-保底');
  assert.deepEqual(byName('家宽-GPT-保底').proxies.slice(0, 2), ['家宽-美国高级-自动', 'GPT-严选自动']);
  assert.equal(byName('家宽-GPT-保底')['expected-status'], '401');
  assert.equal(byName('家宽-GPT-保底').lazy, false);

  // Standard-only service: pool = standard top (multi-region wrapper), then legacy members.
  assert.equal(byName('Google').proxies[0], '家宽-Google-保底');
  assert.deepEqual(byName('家宽-Google-保底').proxies.slice(0, 2), ['家宽-标准-自动', 'Google-严选自动']);

  // Linux.do is a premium service with its own dedicated group.
  assert.equal(byName('Linux.do').proxies[0], '家宽-Linux.do-保底');
  assert.deepEqual(byName('家宽-Linux.do-保底').proxies.slice(0, 2), ['家宽-美国高级-自动', '节点选择']);

  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('A service assigned to both tiers gets premium first, then standard, then legacy', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const output = applyMihomoResidential(config, {
    residential: residentialConfig({
      premiumServices: ['Claude'],
      standardServices: ['Claude'],
    }),
    probes: allPassed([...premiumExits, ...standardExits]),
  });
  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);
  assert.deepEqual(byName('家宽-Claude-保底').proxies.slice(0, 3), ['家宽-美国高级-自动', '家宽-标准-自动', 'Claude-严选自动']);
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo leaves every group untouched when every home probe fails (native nodes direct)', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const before = structuredClone(config['proxy-groups']);
  const failed = [...premiumExits, ...standardExits].map((e) => ({ id: e.id, ok: false, error: 'timeout' }));
  const output = applyMihomoResidential(config, {
    residential: residentialConfig(),
    probes: failed,
  });

  assert.deepEqual(output['proxy-groups'], before);
  assert.ok(!output.proxies.some((proxy) => proxy.name.startsWith('家宽-')));
  assert.ok(!output['proxy-groups'].some((group) => group.name.startsWith('家宽-')));
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo skips a service whose only assigned tier has no passing exits', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const beforeGoogle = structuredClone(config['proxy-groups'].find((group) => group.name === 'Google'));
  const probes = [
    ...allPassed(premiumExits),
    ...standardExits.map((e) => ({ id: e.id, ok: false, error: 'timeout' })),
  ];
  const output = applyMihomoResidential(config, { residential: residentialConfig(), probes });

  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);
  assert.deepEqual(byName('Google'), beforeGoogle, 'standard-only service must stay on legacy when standard tier is dead');
  assert.ok(!output['proxy-groups'].some((group) => group.name.startsWith('家宽-标准')));
  assert.equal(byName('GPT').proxies[0], '家宽-GPT-保底', 'premium service still gets its pool');
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('sing-box mirrors the tier/region nesting and per-service fallback', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  const output = applySingBoxResidential(config, {
    residential: residentialConfig(),
    probes: allPassed([...premiumExits, ...standardExits]),
  });

  const byTag = (tag) => output.outbounds.find((outbound) => outbound.tag === tag);
  assert.equal(byTag('家宽-129').type, 'http');
  assert.equal(byTag('家宽-129').detour, '中转-测速');
  assert.equal(byTag('中转-测速').type, 'urltest');

  assert.deepEqual(byTag('家宽-美国高级-自动').outbounds, ['家宽-129', '家宽-130']);
  assert.deepEqual(byTag('家宽-日本标准-自动').outbounds, ['家宽-jp-01', '家宽-jp-02']);
  assert.deepEqual(byTag('家宽-标准-自动').outbounds.sort(), ['家宽-日本标准-自动', '家宽-英国标准-自动'].sort());

  assert.equal(byTag('GPT').default, '家宽-GPT-保底');
  assert.deepEqual(byTag('家宽-GPT-保底').outbounds.slice(0, 2), ['家宽-美国高级-自动', 'GPT-严选自动']);
  assert.equal(byTag('Google').default, '家宽-Google-保底');
  assert.deepEqual(byTag('家宽-Google-保底').outbounds.slice(0, 2), ['家宽-标准-自动', 'Google-严选自动']);
  assert.equal(byTag('Linux.do').default, '家宽-Linux.do-保底');
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('sing-box rebuilds an empty hard pool route around the home fallback', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode({
    antigravity_tier: 'FAIL',
    gemini_tier: 'FAIL',
    google_tier: 'FAIL',
    claude_tier: 'FAIL',
    gpt_tier: 'FAIL',
  })]);
  assert.ok(!config.outbounds.some((outbound) => outbound.tag === 'AntiGravity'));

  const output = applySingBoxResidential(config, {
    residential: residentialConfig({
      standard: [],
      premiumServices: ['AntiGravity'],
      standardServices: [],
    }),
    probes: allPassed(premiumExits),
  });

  const anti = output.outbounds.find((outbound) => outbound.tag === 'AntiGravity');
  assert.ok(anti);
  assert.deepEqual(anti.outbounds, ['家宽-AntiGravity-保底']);
  const rule = output.route.rules.find((item) => (item.domain_suffix || []).includes('cloudaicompanion.googleapis.com'));
  assert.equal(rule.outbound, 'AntiGravity');
  assert.equal(rule.action, undefined);
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('Linux.do gets a dedicated group and rule in both kernels', () => {
  const mihomo = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const mihomoGroup = mihomo['proxy-groups'].find((group) => group.name === 'Linux.do');
  assert.ok(mihomoGroup, 'mihomo must expose a Linux.do group');
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,linux.do,Linux.do'));
  const linuxRuleIdx = mihomo.rules.indexOf('DOMAIN-SUFFIX,linux.do,Linux.do');
  const googleIdx = mihomo.rules.indexOf('GEOSITE,google,Google');
  assert.ok(linuxRuleIdx < googleIdx, 'linux.do rule must precede the broad Google rule');

  const singBox = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  assert.ok(singBox.outbounds.some((outbound) => outbound.tag === 'Linux.do'));
  const sbRule = singBox.route.rules.find((rule) => (rule.domain_suffix || []).includes('linux.do'));
  assert.equal(sbRule.outbound, 'Linux.do');
  const sbGoogleIdx = singBox.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geosite-google'));
  const sbLinuxIdx = singBox.route.rules.indexOf(sbRule);
  assert.ok(sbLinuxIdx < sbGoogleIdx, 'sing-box linux.do rule must precede geosite-google');
});

test('HTTPS token-subdomain exits need no Basic auth and emit TLS in both kernels', () => {
  const httpsExit = {
    id: 'ur-us-01',
    host: 'token0123.by-us-fmt-5-edge-1.bringyour.com',
    port: 7149,
    tier: 'standard',
    region: 'US',
    scheme: 'https',
  };
  const config = normalizeResidentialConfig({
    exits: [httpsExit],
    standard_services: ['Google'],
  });
  assert.equal(config.exits[0].scheme, 'https');
  assert.equal(config.exits[0].username, '');
  assert.equal(config.exits[0].secret, '');

  // An http exit without credentials must still be rejected.
  assert.throws(() => normalizeResidentialConfig({
    exits: [{ ...httpsExit, scheme: 'http' }],
  }), /incomplete credentials/);

  const mihomo = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
  });
  const proxy = mihomo.proxies.find((p) => p.name === '家宽-ur-us-01');
  assert.equal(proxy.type, 'http');
  assert.equal(proxy.tls, true);
  assert.equal(proxy['skip-cert-verify'], true);
  assert.ok(!('username' in proxy), 'https token exit must not emit username');
  assert.ok(!('password' in proxy), 'https token exit must not emit password');

  const singBox = applySingBoxResidential(SingBoxBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
  });
  const outbound = singBox.outbounds.find((o) => o.tag === '家宽-ur-us-01');
  assert.equal(outbound.type, 'http');
  assert.deepEqual(outbound.tls, { enabled: true, insecure: true });
  assert.ok(!('username' in outbound));
  assert.ok(!('password' in outbound));
});

test('region labels render as clean CJK, never mojibake', () => {
  const exits = ['AU', 'US', 'JP', 'GB', 'SG', 'DE', 'VN', 'BR', 'AE'].map((cc, i) => exit(`r-${cc}`, `203.0.113.${i}`, 'standard', cc));
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: residentialConfig({ premium: [], standard: exits, premiumServices: [], standardServices: ['Google'] }),
    probes: allPassed(exits),
  });
  const regionGroups = output['proxy-groups']
    .filter((g) => /^家宽-.+标准-自动$/.test(g.name) && g.name !== '家宽-标准-自动')
    .map((g) => g.name);
  assert.equal(regionGroups.length, exits.length);
  for (const name of regionGroups) {
    const label = name.replace(/^家宽-/, '').replace(/标准-自动$/, '');
    assert.ok(label.length > 0, `empty region label in ${name}`);
    assert.ok([...label].every((ch) => /[\u4e00-\u9fff]/.test(ch)), `non-CJK region label in ${name}`);
  }
  assert.ok(regionGroups.includes('家宽-澳大利亚标准-自动'), 'AU must render as 澳大利亚, not mojibake');
});

test('Orchestrator applies tiered residential groups to both generated formats and reports screened exits', async () => {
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
        return metas.map((meta) => ({ ...probedNode(), meta }));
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
      residentialProber: async () => allPassed([...premiumExits, ...standardExits]),
    });

    const result = await orchestrator.generateSubscription({ forceRefresh: true });
    assert.ok(result.yaml.includes('name: 家宽-GPT-保底'));
    assert.ok(result.yaml.includes('name: 家宽-美国高级-自动'));
    assert.ok(result.yaml.includes('name: 家宽-标准-自动'));
    assert.ok(result.yaml.includes('dialer-proxy: 中转-测速'));
    assert.ok(result.yaml.includes('DOMAIN-SUFFIX,linux.do,Linux.do'));
    assert.ok(result.singbox.includes('"tag": "家宽-GPT-保底"'));
    assert.ok(result.singbox.includes('"detour": "中转-测速"'));
    assert.equal(result.meta.residential.passed_exits, 5);
    assert.equal(result.meta.residential.configured_exits, 5);
    assert.ok(result.meta.residential.premium_services.includes('Linux.do'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
