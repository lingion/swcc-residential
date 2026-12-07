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
  probeResidentialExits,
  scorePurity,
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

test('Residential probe requires body and status evidence across direct targets', async () => {
  const config = normalizeResidentialConfig({
    exits: [exit('probe-1', '198.51.100.20', 'standard', 'US')],
    connectivity_min_targets: 3,
  });
  const fetchImpl = async (url) => {
    if (url.includes('api.ipify.org')) return { ok: true, status: 200, text: async () => '{"ip":"198.51.100.20"}' };
    if (url.includes('generate_204')) return { ok: true, status: 204, text: async () => '' };
    return { ok: true, status: 200, text: async () => 'not the GitHub metadata body' };
  };
  const [result] = await probeResidentialExits(config, { fetchImpl, attempts: 1 });
  assert.equal(result.ok, false);
  assert.equal(result.error, 'connectivity_below_threshold');
  assert.equal(result.target_checks.filter((target) => target.ok).length, 2);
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

  // Premium-only service: pool contains only the premium residential tier.
  assert.equal(byName('GPT').proxies[0], '家宽-GPT-保底');
  assert.deepEqual(byName('家宽-GPT-保底').proxies, ['家宽-美国高级-自动']);
  assert.equal(byName('家宽-GPT-保底')['expected-status'], '401');
  assert.equal(byName('家宽-GPT-保底').lazy, false);

  // Standard-only service: pool contains only the standard residential tier.
  assert.equal(byName('Google').proxies[0], '家宽-Google-保底');
  assert.deepEqual(byName('家宽-Google-保底').proxies, ['家宽-标准-自动']);

  // Linux.do is a premium service with its own dedicated group.
  assert.equal(byName('Linux.do').proxies[0], '家宽-Linux.do-保底');
  assert.deepEqual(byName('家宽-Linux.do-保底').proxies, ['家宽-美国高级-自动']);

  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo keeps every residential-backed service fail-closed to home exits', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const serviceNames = [
    'AntiGravity',
    'Gemini',
    'Google',
    'Claude',
    'GPT',
    '微软',
    'Apple',
    'FCM',
    'AI-Other',
    'YouTube',
    'Telegram',
    'GitHub',
    'Meta',
    'Linux.do',
  ];
  const output = applyMihomoResidential(config, {
    residential: residentialConfig({
      premium: premiumExits,
      standard: [],
      premiumServices: serviceNames,
      standardServices: [],
    }),
    probes: allPassed(premiumExits),
  });

  const baseProxyNames = new Set(config.proxies.map((proxy) => proxy.name));
  const baseGroupNames = new Set(config['proxy-groups'].map((group) => group.name));
  for (const service of serviceNames) {
    const top = output['proxy-groups'].find((group) => group.name === service);
    assert.ok(top, `${service} group must exist`);
    const fallbackName = `家宽-${service}-保底`;
    assert.equal(top.proxies[0], fallbackName, `${service} must enter through its home wrapper`);

    const fallback = output['proxy-groups'].find((group) => group.name === fallbackName);
    assert.ok(fallback, `${service} home wrapper must exist`);
    assert.ok(fallback.proxies.length > 0, `${service} home wrapper must not be empty`);
    assert.ok(
      fallback.proxies.every((member) => member.startsWith('家宽-')),
      `${service} home wrapper must not fall back to native nodes: ${fallback.proxies.join(', ')}`,
    );
    assert.ok(
      fallback.proxies.every((member) => !baseProxyNames.has(member) && !baseGroupNames.has(member)),
      `${service} home wrapper contains a pre-residential member`,
    );
  }
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo routes all Antigravity auxiliary hosts before broad Google and FCM rules', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const output = applyMihomoResidential(config, {
    residential: residentialConfig({
      premiumServices: ['AntiGravity', 'Gemini'],
      standardServices: [],
    }),
    probes: allPassed(premiumExits),
  });
  const auxiliaryHosts = [
    'daily-cloudcode-pa.googleapis.com',
    'aicode.googleapis.com',
    'jetski-webchannel.googleapis.com',
    'optimizationguide-pa.googleapis.com',
    'signaler-pa.clients6.google.com',
  ];
  const broadGoogleIndex = output.rules.indexOf('GEOSITE,google,Google');
  const fcmIndex = output.rules.indexOf('GEOSITE,googlefcm,FCM');
  for (const host of auxiliaryHosts) {
    const ruleIndex = output.rules.findIndex((rule) => rule.includes(`,${host},`));
    assert.ok(ruleIndex >= 0, `${host} must have an explicit residential service rule`);
    assert.ok(ruleIndex < broadGoogleIndex, `${host} rule must precede broad Google`);
    assert.ok(ruleIndex < fcmIndex, `${host} rule must precede FCM`);
    assert.match(output.rules[ruleIndex], /,(AntiGravity|Gemini)$/);
  }
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('A service assigned to both tiers gets premium first, then standard', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const output = applyMihomoResidential(config, {
    residential: residentialConfig({
      premiumServices: ['Claude'],
      standardServices: ['Claude'],
    }),
    probes: allPassed([...premiumExits, ...standardExits]),
  });
  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);
  assert.deepEqual(byName('家宽-Claude-保底').proxies, ['家宽-美国高级-自动', '家宽-标准-自动']);
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo rejects every configured service when every home probe fails', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const failed = [...premiumExits, ...standardExits].map((e) => ({ id: e.id, ok: false, error: 'timeout' }));
  const output = applyMihomoResidential(config, {
    residential: residentialConfig(),
    probes: failed,
  });

  for (const service of [
    'AntiGravity', 'Gemini', 'Google', 'Claude', 'GPT', '微软', 'Apple',
    'AI-Other', 'YouTube', 'Telegram', 'GitHub', 'Linux.do', '漏网之鱼',
  ]) {
    assert.deepEqual(
      output['proxy-groups'].find((group) => group.name === service)?.proxies,
      ['REJECT'],
      `${service} must fail closed when no home exit is available`,
    );
  }
  assert.ok(!output.proxies.some((proxy) => proxy.name.startsWith('家宽-')));
  assert.ok(!output['proxy-groups'].some((group) => group.name.startsWith('家宽-')));
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('Mihomo rejects a service whose only assigned tier has no passing exits', () => {
  const config = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const probes = [
    ...allPassed(premiumExits),
    ...standardExits.map((e) => ({ id: e.id, ok: false, error: 'timeout' })),
  ];
  const output = applyMihomoResidential(config, { residential: residentialConfig(), probes });

  const byName = (name) => output['proxy-groups'].find((group) => group.name === name);
  assert.deepEqual(byName('Google').proxies, ['REJECT'], 'standard-only service must fail closed when standard tier is dead');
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
  assert.deepEqual(byTag('家宽-GPT-保底').outbounds, ['家宽-美国高级-自动']);
  assert.equal(byTag('Google').default, '家宽-Google-保底');
  assert.deepEqual(byTag('家宽-Google-保底').outbounds, ['家宽-标准-自动']);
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

test('sing-box rejects configured service routes when home exits are unavailable', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  const failed = [...premiumExits, ...standardExits].map((e) => ({ id: e.id, ok: false, error: 'timeout' }));
  const output = applySingBoxResidential(config, {
    residential: residentialConfig(),
    probes: failed,
  });

  const routeMatches = [
    ['AntiGravity', (rule) => (rule.domain_suffix || []).includes('cloudaicompanion.googleapis.com')],
    ['Gemini', (rule) => (rule.domain || []).includes('gemini.google.com')],
    ['Google', (rule) => (rule.rule_set || []).includes('geosite-google')],
    ['Claude', (rule) => (rule.domain || []).includes('api.anthropic.com')],
    ['GPT', (rule) => (rule.rule_set || []).includes('geosite-openai')],
    ['Linux.do', (rule) => (rule.domain_suffix || []).includes('linux.do')],
  ];
  for (const [service, matches] of routeMatches) {
    const rule = output.route.rules.find(matches);
    assert.ok(rule, `${service} must retain a route when no home exit is available`);
    assert.equal(rule.action, 'reject', `${service} must fail closed when no home exit is available`);
    assert.equal(rule.outbound, undefined, `${service} must not retain a normal outbound`);
  }
  assert.ok(
    !output.route.rules.some((rule) => rule.outbound === 'AntiGravity'),
    'AntiGravity must not retain a normal outbound when all home exits fail',
  );
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('sing-box routes Antigravity auxiliary hosts to the residential service before broad Google and FCM', () => {
  const config = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  const output = applySingBoxResidential(config, {
    residential: residentialConfig({
      premiumServices: ['AntiGravity'],
      standardServices: [],
    }),
    probes: allPassed(premiumExits),
  });
  const auxiliaryHosts = [
    'daily-cloudcode-pa.googleapis.com',
    'aicode.googleapis.com',
    'jetski-webchannel.googleapis.com',
    'optimizationguide-pa.googleapis.com',
    'signaler-pa.clients6.google.com',
  ];
  const broadGoogleIndex = output.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geosite-google'));
  const fcmIndex = output.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geosite-googlefcm'));
  for (const host of auxiliaryHosts) {
    const ruleIndex = output.route.rules.findIndex((rule) => (rule.domain_suffix || []).includes(host));
    assert.ok(ruleIndex >= 0, `${host} must have an explicit residential service rule`);
    assert.equal(output.route.rules[ruleIndex].outbound, 'AntiGravity');
    assert.ok(ruleIndex < broadGoogleIndex, `${host} rule must precede broad Google`);
    assert.ok(ruleIndex < fcmIndex, `${host} rule must precede FCM`);
  }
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

test('Meta gets a dedicated group and rules in both kernels', () => {
  const mihomo = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const mihomoGroup = mihomo['proxy-groups'].find((group) => group.name === 'Meta');
  assert.ok(mihomoGroup, 'mihomo must expose a Meta group');
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,facebook.com,Meta'));
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,instagram.com,Meta'));
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,threads.net,Meta'));
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,robinfrontend-pa.googleapis.com,Gemini'));
  assert.ok(mihomo.rules.includes('DOMAIN-SUFFIX,firebaseinstallations.googleapis.com,Gemini'));
  const metaRuleIdx = mihomo.rules.indexOf('DOMAIN-SUFFIX,facebook.com,Meta');
  const googleIdx = mihomo.rules.indexOf('GEOSITE,google,Google');
  assert.ok(metaRuleIdx < googleIdx, 'Meta rules must precede the broad Google rule');

  const singBox = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  assert.ok(singBox.outbounds.some((outbound) => outbound.tag === 'Meta'));
  const sbRule = singBox.route.rules.find((rule) => (rule.domain_suffix || []).includes('instagram.com'));
  assert.equal(sbRule.outbound, 'Meta');
  const sbGeminiAppRule = singBox.route.rules.find((rule) => (rule.domain_suffix || []).includes('robinfrontend-pa.googleapis.com'));
  assert.equal(sbGeminiAppRule.outbound, 'Gemini');
  assert.ok(singBox.route.rules.some((rule) => (rule.rule_set || []).includes('geosite-facebook')));
  const sbGoogleIdx = singBox.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geosite-google'));
  const sbMetaIdx = singBox.route.rules.indexOf(sbRule);
  assert.ok(sbMetaIdx < sbGoogleIdx, 'sing-box Meta rule must precede geosite-google');
});

test('WorkBuddy and CodeBuddy international .ai domains route to AI-Other before CN rules in both kernels', () => {
  const mihomo = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const wbIdx = mihomo.rules.indexOf('DOMAIN-SUFFIX,workbuddy.ai,AI-Other');
  const cbIdx = mihomo.rules.indexOf('DOMAIN-SUFFIX,codebuddy.ai,AI-Other');
  const cnGeositeIdx = mihomo.rules.indexOf('GEOSITE,cn,国内直连');
  const cnGeoipIdx = mihomo.rules.indexOf('GEOIP,CN,国内直连');
  assert.ok(wbIdx >= 0, 'mihomo must route workbuddy.ai to AI-Other');
  assert.ok(cbIdx >= 0, 'mihomo must route codebuddy.ai to AI-Other');
  assert.ok(wbIdx < cnGeositeIdx && cbIdx < cnGeositeIdx, 'mihomo .ai rules must precede GEOSITE,cn');
  assert.ok(wbIdx < cnGeoipIdx && cbIdx < cnGeoipIdx, 'mihomo .ai rules must precede GEOIP,CN');
  assert.equal(mihomo.rules.some((rule) => rule.includes('workbuddy.cn')), false);
  assert.deepEqual(ConfigValidator.validateStructure(mihomo), []);

  const singBox = SingBoxBuilder.buildFromProbedNodes([probedNode()]);
  const sbRuleIdx = singBox.route.rules.findIndex(
    (rule) => (rule.domain_suffix || []).includes('workbuddy.ai') && (rule.domain_suffix || []).includes('codebuddy.ai'),
  );
  const sbCnGeositeIdx = singBox.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geosite-cn'));
  const sbCnGeoipIdx = singBox.route.rules.findIndex((rule) => (rule.rule_set || []).includes('geoip-cn'));
  assert.ok(sbRuleIdx >= 0, 'sing-box must route workbuddy.ai and codebuddy.ai');
  assert.equal(singBox.route.rules[sbRuleIdx].outbound, 'AI-Other');
  assert.ok(sbRuleIdx < sbCnGeositeIdx, 'sing-box .ai rule must precede geosite-cn');
  assert.ok(sbRuleIdx < sbCnGeoipIdx, 'sing-box .ai rule must precede geoip-cn');
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(singBox), []);

  const failedSingBox = applySingBoxResidential(singBox, {
    residential: residentialConfig({ standardServices: ['AI-Other'] }),
    probes: [...premiumExits, ...standardExits].map((e) => ({ id: e.id, ok: false, error: 'timeout' })),
  });
  const failedRule = failedSingBox.route.rules[sbRuleIdx];
  assert.equal(failedRule.action, 'reject');
  assert.equal(failedRule.outbound, undefined);
});

test('Premium exits dial through the dedicated premium relay group, not the generic relay', () => {
  const config = normalizeResidentialConfig({
    exits: [...premiumExits, ...standardExits],
    premium_services: ['GPT'],
    standard_services: [],
    premium_relay_group: '中转-测速-高级',
    premium_relay_groups: ['GPT-严选自动'],
  });

  const mihomo = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes: allPassed([...premiumExits, ...standardExits]),
  });
  const premiumHome = mihomo.proxies.find((p) => p.name === '家宽-129');
  assert.equal(premiumHome['dialer-proxy'], '中转-测速-高级');
  const premiumRelay = mihomo['proxy-groups'].find((g) => g.name === '中转-测速-高级');
  assert.ok(premiumRelay, 'premium relay group must exist');
  assert.equal(premiumRelay.type, 'url-test');
  assert.ok(premiumRelay.proxies.length > 0);
  assert.ok(premiumRelay.proxies.every((name) => !name.startsWith('家宽-')), 'premium relay must only contain native nodes');

  const singBox = applySingBoxResidential(SingBoxBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes: allPassed([...premiumExits, ...standardExits]),
  });
  const premiumOutbound = singBox.outbounds.find((o) => o.tag === '家宽-129');
  assert.equal(premiumOutbound.detour, '中转-测速-高级');
  const premiumRelaySb = singBox.outbounds.find((o) => o.tag === '中转-测速-高级');
  assert.ok(premiumRelaySb, 'sing-box premium relay group must exist');
  assert.equal(premiumRelaySb.type, 'urltest');
  assert.ok(premiumRelaySb.outbounds.length > 0);
  assert.ok(premiumRelaySb.outbounds.every((tag) => !tag.startsWith('家宽-')), 'premium relay must only contain native nodes');
});

test('Purity scoring penalises datacenter/proxy/mobile while sparing residential carriers', () => {
  // Real residential line: full marks.
  const home = scorePurity({
    isp: 'Chunghwa Telecom',
    org: 'HiNet',
    as: 'AS3462 Chunghwa Telecom',
    hosting: false,
    proxy: false,
    mobile: false,
    reverse: '123-45-67-89.hinet.net',
  });
  assert.equal(home.score, 100);

  // AWS / Oracle / Hetzner must be crushed.
  for (const row of [
    { isp: 'Amazon.com, Inc.', org: 'AWS EC2', as: 'AS16509 Amazon', hosting: true, proxy: false, mobile: false },
    { isp: 'Oracle Corporation', org: 'Oracle Cloud', as: 'AS31898 Oracle', hosting: true, proxy: false, mobile: false },
    { isp: 'Hetzner Online GmbH', org: 'Hetzner', as: 'AS24940 Hetzner', hosting: true, proxy: false, mobile: false },
  ]) {
    assert.ok(scorePurity(row).score <= 10, `datacenter must score near zero, got ${scorePurity(row).score}`);
  }

  // Proxy flag and mobile flag subtract but are not absolute zero by themselves.
  assert.ok(scorePurity({ proxy: true }).score < 100);
  assert.ok(scorePurity({ mobile: true }).score < 100);

  // PTR markers for a cloud hostname also penalise.
  assert.ok(scorePurity({ reverse: 'server-01.compute.amazonaws.com' }).score < 100);

  const gocode = scorePurity({
    isp: 'GoCodeIT Inc',
    org: 'GoCodeIT Inc',
    as: 'AS835 GoCodeIT Inc',
    reverse: '23-246-184-30.ewr.static.as835.net',
    hosting: false,
    proxy: false,
    mobile: false,
  });
  assert.equal(gocode.score, 0);
  assert.ok(gocode.reasons.includes('asn:gocodeit'));
});

test('Standard pool keeps the top five by purity then latency and deduplicates egress IPs', () => {
  // 8 standard exits. Give the first six distinct purity rows so ranking is
  // deterministic; exit 5 and 6 share an IP, so only one of them may survive.
  const exits = Array.from({ length: 8 }, (_, i) => exit(`s-${i + 1}`, `198.51.100.${i + 1}`, 'standard', i % 2 ? 'JP' : 'US'));
  const probes = exits.map((e, i) => {
    const score = [100, 100, 90, 70, 60, 60, 20, 0][i];
    return {
      id: e.id,
      ok: true,
      egress_ip: i === 5 ? exits[4].expected_ip : e.expected_ip,
      latency_ms: 100 + i * 10,
      purity: { score, reasons: [], isp: `ISP-${i}`, hosting: false, proxy: false, mobile: false },
    };
  });
  const config = normalizeResidentialConfig({
    exits,
    premium_services: [],
    standard_services: ['Google'],
    standard_max_exits: 5,
  });
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes,
  });

  // Highest scores survive; the duplicate egress IP keeps only the first occurrence.
  const homeNames = output.proxies.filter((p) => p.name.startsWith('家宽-s-')).map((p) => p.name);
  assert.deepEqual(homeNames.sort(), ['家宽-s-1', '家宽-s-2', '家宽-s-3', '家宽-s-4', '家宽-s-5'].sort());

  // Same score with different latency: faster one should rank ahead.
  const fastExits = [
    exit('f-1', '203.0.113.1', 'standard', 'US'),
    exit('f-2', '203.0.113.2', 'standard', 'US'),
  ];
  const fastConfig = normalizeResidentialConfig({
    exits: fastExits,
    premium_services: [],
    standard_services: ['Google'],
    standard_max_exits: 1,
  });
  const fastOutput = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: fastConfig,
    probes: [
      { id: 'f-1', ok: true, egress_ip: '203.0.113.1', latency_ms: 50, purity: { score: 100, reasons: [] } },
      { id: 'f-2', ok: true, egress_ip: '203.0.113.2', latency_ms: 500, purity: { score: 100, reasons: [] } },
    ],
  });
  const fastHomeNames = fastOutput.proxies.filter((p) => p.name.startsWith('家宽-f-')).map((p) => p.name);
  assert.deepEqual(fastHomeNames, ['家宽-f-1'], 'faster same-score exit must win');
});

test('Standard pool excludes infrastructure evidence before taking the top five', () => {
  const exits = Array.from({ length: 6 }, (_, i) => exit(`e-${i + 1}`, `198.51.100.${i + 1}`, 'standard', 'US'));
  const probes = exits.map((e, i) => ({
    id: e.id,
    ok: true,
    egress_ip: e.expected_ip,
    latency_ms: 10 + i,
    purity: i === 0
      ? { score: 0, reasons: ['asn:gocodeit'], isp: 'GoCodeIT Inc', hosting: false, proxy: false }
      : { score: 90 - i, reasons: [], isp: `ISP-${i}`, hosting: false, proxy: false },
  }));
  const config = normalizeResidentialConfig({ exits, standard_max_exits: 5 });
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes,
  });
  const names = output.proxies.filter((p) => p.name.startsWith('家宽-')).map((p) => p.name);
  assert.equal(names.length, 5);
  assert.ok(!names.includes('家宽-e-1'));
  assert.deepEqual(names, ['家宽-e-2', '家宽-e-3', '家宽-e-4', '家宽-e-5', '家宽-e-6']);
});

test('Standard pool penalises repeated egress IP evidence', () => {
  const exits = Array.from({ length: 6 }, (_, i) => exit(`shared-${i + 1}`, `198.51.100.${i + 1}`, 'standard', 'US'));
  const probes = exits.map((e, i) => ({
    id: e.id,
    ok: true,
    egress_ip: i < 2 ? '203.0.113.9' : e.expected_ip,
    latency_ms: 10 + i,
    purity: { score: 100, reasons: [], isp: `ISP-${i}`, hosting: false, proxy: false },
  }));
  const config = normalizeResidentialConfig({ exits, standard_max_exits: 5 });
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes,
  });
  const names = output.proxies.filter((p) => p.name.startsWith('家宽-')).map((p) => p.name);
  assert.equal(names.length, 5);
  assert.ok(names.includes('家宽-shared-1'));
  assert.ok(!names.includes('家宽-shared-2'));
});

test('Premium exits bypass standard purity trimming entirely', () => {
  const config = normalizeResidentialConfig({
    exits: [...premiumExits, ...standardExits],
    premium_services: ['GPT'],
    standard_services: [],
    standard_max_exits: 1,
  });
  const probes = [
    ...premiumExits.map((e, i) => ({
      id: e.id,
      ok: true,
      egress_ip: e.expected_ip,
      latency_ms: 10 + i,
      purity: { score: 0, reasons: ['hosting'] },
    })),
    ...standardExits.map((e) => ({ id: e.id, ok: true, egress_ip: e.expected_ip, latency_ms: 20, purity: { score: 100, reasons: [] } })),
  ];
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: config,
    probes,
  });
  // Both premium exits survive even though purity=0; only one standard (by rank) survives.
  assert.ok(output.proxies.some((p) => p.name === '家宽-129'));
  assert.ok(output.proxies.some((p) => p.name === '家宽-130'));
  const standardHomes = output.proxies.filter((p) => /^家宽-(jp|gb)-/.test(p.name)).map((p) => p.name);
  assert.equal(standardHomes.length, 1);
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
  // Default standard_max_exits is 5, so only the top five by score/latency
  // survive. All nine have the same purity (no row -> null), so the first five
  // by construction order win. AU is first and must still render as 澳大利亚.
  const output = applyMihomoResidential(GroupBuilder.buildFromProbedNodes([probedNode()]), {
    residential: residentialConfig({ premium: [], standard: exits, premiumServices: [], standardServices: ['Google'] }),
    probes: allPassed(exits),
  });
  const regionGroups = output['proxy-groups']
    .filter((g) => /^家宽-.+标准-自动$/.test(g.name) && g.name !== '家宽-标准-自动')
    .map((g) => g.name);
  assert.equal(regionGroups.length, 5);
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
