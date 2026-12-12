import test from 'node:test';
import assert from 'node:assert/strict';

import { GroupBuilder } from '../src/groups.mjs';
import { SingBoxBuilder } from '../src/singbox.mjs';
import { ConfigValidator } from '../src/validator.mjs';
import {
  applyMihomoResidential,
  applySingBoxResidential,
  normalizeResidentialConfig,
} from '../src/residential.mjs';
import {
  buildRelayMembers,
  selectRelayCandidates,
} from '../src/relay_pool.mjs';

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
    exits: [{
      id: 'ur-us-01',
      host: 'token.by-us.bringyour.com',
      port: 7149,
      tier: 'standard',
      region: 'US',
      scheme: 'https',
    }],
    premium_services: [],
    standard_services: ['Google'],
  });
}

function freeYamlConfig(overrides = {}) {
  return {
    proxies: [
      {
        name: '免费-台湾-1.1.1.1-001-1',
        type: 'http',
        server: 'tw.example.com',
        port: 1443,
        username: 'user',
        password: 'pass',
        tls: true,
        'skip-cert-verify': false,
        sni: 'tw.example.com',
      },
      {
        name: '免费-美国-2.2.2.2-002-2',
        type: 'socks5',
        server: '2.2.2.2',
        port: 62000,
        username: 'u2',
        password: 'p2',
      },
      {
        name: '免费-德国-3.3.3.3-003-3',
        type: 'ss',
        server: '3.3.3.3',
        port: 8388,
        cipher: 'aes-256-gcm',
        password: 'p3',
      },
      ...(overrides.extra || []),
    ],
  };
}

test('Only plain proxy types are eligible as relay first hops', () => {
  const candidates = selectRelayCandidates(freeYamlConfig());
  assert.deepEqual(candidates.map((item) => item.type), ['http', 'socks5', 'ss']);
  assert.equal(candidates.length, 3, 'mihomo dials the next hop through any supported protocol');
});

test('Relay candidates drop half-filled credentials and broken endpoints', () => {
  const candidates = selectRelayCandidates({
    proxies: [
      { name: 'a', type: 'http', server: 'a.example.com', port: 443, username: 'u' },
      { name: 'b', type: 'http', server: 'b.example.com', port: 0 },
      { name: 'c', type: 'socks5', server: 'c.example.com' },
      { name: '', type: 'http', server: 'd.example.com', port: 443 },
    ],
  });
  assert.deepEqual(candidates, []);
});

test('Anonymous http and socks relays stay eligible; only half credential pairs drop', () => {
  // Free feeds routinely publish unauthenticated http/socks exits. The
  // documented rule rejects only half-filled credential pairs, so a node
  // with no credentials at all must survive the relay screen.
  const candidates = selectRelayCandidates({
    proxies: [
      { name: 'anon-http', type: 'http', server: 'a.example.com', port: 8080 },
      { name: 'anon-socks', type: 'socks5', server: 'b.example.com', port: 1080 },
      { name: 'half-http', type: 'http', server: 'c.example.com', port: 8080, username: 'u' },
      { name: 'half-pass', type: 'socks5', server: 'd.example.com', port: 1080, password: 'p' },
    ],
  });
  assert.deepEqual(candidates.map((item) => item.name), ['anon-http', 'anon-socks']);
});

test('The relay limit keeps the published ranking order', () => {
  const candidates = selectRelayCandidates(freeYamlConfig(), { limit: 1 });
  assert.equal(candidates.length, 1);
  assert.equal(candidates[0].type, 'http');
});

test('Relay members are renamed, udp-disabled and converted per kernel', () => {
  const built = buildRelayMembers(freeYamlConfig());
  assert.equal(built.total, 3);
  assert.equal(built.mihomoProxies.length, 3);
  assert.equal(built.singBoxOutbounds.length, 3);
  assert.ok(built.mihomoProxies.every((proxy) => proxy.udp === false));
  assert.ok(built.mihomoProxies.every((proxy) => proxy.name.startsWith('中转-免费-')));
  assert.equal(built.singBoxOutbounds[0].type, 'http');
  assert.equal(built.singBoxOutbounds[0].username, 'user');
  assert.deepEqual(built.singBoxOutbounds[0].tls, { enabled: true, insecure: false });
  assert.equal(built.singBoxOutbounds[1].type, 'socks');
  assert.equal(built.singBoxOutbounds[1].version, '5');
  assert.equal(built.singBoxOutbounds[2].type, 'shadowsocks');
});

test('The mihomo relay group is backed by the free pool instead of the airport feed', () => {
  const built = buildRelayMembers(freeYamlConfig());
  const base = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const legacyName = base.proxies[0].name;
  const output = applyMihomoResidential(base, {
    residential: residentialConfig(),
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
    relayPool: {
      mihomoProxies: built.mihomoProxies,
      singBoxOutbounds: built.singBoxOutbounds,
    },
  });

  const relay = output['proxy-groups'].find((group) => group.name === '中转-测速');
  assert.ok(relay);
  assert.equal(relay.type, 'url-test');
  assert.deepEqual(relay.proxies, built.mihomoProxies.map((proxy) => proxy.name));
  assert.ok(
    !relay.proxies.includes(legacyName),
    'the legacy airport node must not stay in the relay group',
  );
  for (const name of relay.proxies) {
    assert.ok(output.proxies.some((proxy) => proxy.name === name), 'every relay member must exist in proxies');
  }

  const home = output.proxies.find((proxy) => proxy.name === '家宽-ur-us-01');
  assert.equal(home['dialer-proxy'], '中转-测速');
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('The relay group keeps the airport feed when no relay pool is available', () => {
  const base = GroupBuilder.buildFromProbedNodes([probedNode()]);
  const legacyName = base.proxies[0].name;
  const output = applyMihomoResidential(base, {
    residential: residentialConfig(),
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
    relayPool: { mihomoProxies: [], singBoxOutbounds: [] },
  });
  const relay = output['proxy-groups'].find((group) => group.name === '中转-测速');
  assert.ok(relay.proxies.includes(legacyName), 'the legacy member must survive an empty relay pool');
  assert.deepEqual(ConfigValidator.validateStructure(output), []);
});

test('sing-box mirrors the relay replacement and keeps every reference valid', () => {
  const built = buildRelayMembers(freeYamlConfig());
  const output = applySingBoxResidential(SingBoxBuilder.buildFromProbedNodes([probedNode()]), {
    residential: residentialConfig(),
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
    relayPool: {
      mihomoProxies: built.mihomoProxies,
      singBoxOutbounds: built.singBoxOutbounds,
    },
  });

  const relay = output.outbounds.find((outbound) => outbound.tag === '中转-测速');
  assert.ok(relay);
  assert.equal(relay.type, 'urltest');
  assert.deepEqual(relay.outbounds, built.singBoxOutbounds.map((outbound) => outbound.tag));
  assert.ok(!relay.outbounds.includes('relay'));

  const home = output.outbounds.find((outbound) => outbound.tag === '家宽-ur-us-01');
  assert.equal(home.detour, '中转-测速');
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(output), []);
});

test('A relay node name never collides with an existing proxy name', () => {
  const built = buildRelayMembers(freeYamlConfig());
  const names = built.mihomoProxies.map((proxy) => proxy.name);
  assert.equal(new Set(names).size, names.length);
  assert.ok(names.every((name) => name.length <= 62));
});

test('The premium relay group never absorbs the free relay members', () => {
  // The premium relay keeps its own strict pool. Free nodes are the generic
  // first hop of the standard exits and must not leak into the premium path.
  // The strict pool can be empty (every AI node failed the probe this run),
  // and the fallback must still exclude the free members.
  const built = buildRelayMembers(freeYamlConfig());
  // Every AI tier fails, so the strict pool of the premium relay groups is
  // empty and the premium relay falls back to the generic node set.
  const base = GroupBuilder.buildFromProbedNodes([probedNode({
    gemini_status: 'FAIL',
    antigravity_tier: 'FAIL',
    gemini_tier: 'FAIL',
    google_tier: 'FAIL',
    claude_tier: 'FAIL',
    gpt_tier: 'FAIL',
  })]);
  const premiumConfig = normalizeResidentialConfig({
    enabled: true,
    relay_group: '中转-测速',
    premium_relay_group: '中转-测速-高级',
    premium_relay_groups: ['AntiGravity-严选自动'],
    exits: [{
      id: 'ur-us-01',
      host: 'token.by-us.bringyour.com',
      port: 7149,
      tier: 'premium',
      region: 'US',
      scheme: 'https',
    }],
    premium_services: ['GPT'],
    standard_services: [],
  });

  const output = applyMihomoResidential(base, {
    residential: premiumConfig,
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
    relayPool: {
      mihomoProxies: built.mihomoProxies,
      singBoxOutbounds: built.singBoxOutbounds,
    },
  });

  const premiumRelay = output['proxy-groups'].find((group) => group.name === '中转-测速-高级');
  assert.ok(premiumRelay, 'premium relay group must exist');
  const leaked = premiumRelay.proxies.filter((name) => name.startsWith('中转-免费-'));
  assert.equal(leaked.length, 0, 'the premium relay group must not contain free relay members');

  const singBox = applySingBoxResidential(SingBoxBuilder.buildFromProbedNodes([probedNode({
    gemini_status: 'FAIL',
    antigravity_tier: 'FAIL',
    gemini_tier: 'FAIL',
    google_tier: 'FAIL',
    claude_tier: 'FAIL',
    gpt_tier: 'FAIL',
  })]), {
    residential: premiumConfig,
    probes: [{ id: 'ur-us-01', ok: true, egress_ip: '23.246.184.30', latency_ms: 9000 }],
    relayPool: {
      mihomoProxies: built.mihomoProxies,
      singBoxOutbounds: built.singBoxOutbounds,
    },
  });
  const premiumOutbound = singBox.outbounds.find((outbound) => outbound.tag === '中转-测速-高级');
  assert.ok(premiumOutbound, 'sing-box premium relay group must exist');
  const leakedTags = premiumOutbound.outbounds.filter((tag) => tag.startsWith('中转-免费-'));
  assert.equal(leakedTags.length, 0, 'the sing-box premium relay group must not contain free relay members');
});
