import fs from 'node:fs';
import net from 'node:net';
import { ProxyAgent, fetch } from 'undici';

const NEUTRAL_HEALTH_URL = 'https://www.gstatic.com/generate_204';
const DEFAULT_RELAY_GROUP = '中转-测速';
const DEFAULT_PREMIUM_RELAY_GROUP = '中转-测速-高级';
const DEFAULT_PROBE_URL = 'https://api.ipify.org?format=json';
const DEFAULT_PROBE_TIMEOUT_MS = 15000;
const DEFAULT_CONNECTIVITY_TARGETS = [
  { url: DEFAULT_PROBE_URL, kind: 'ip' },
  { url: 'https://www.gstatic.com/generate_204', kind: 'status', expected_status: 204 },
  { url: 'https://api.github.com/meta', kind: 'body', expected_text: 'verifiable_password_authentication' },
];
const VALID_TIERS = new Set(['premium', 'standard']);
const VALID_SCHEMES = new Set(['http', 'https']);
const DEFAULT_STANDARD_MAX_EXITS = 5;

// Cloud/datacenter ASN markers. Deliberately excludes residential carriers
// that also appear in FACILITY_PATTERNS (HiNet, Chunghwa, KDDI, NTT, SoftBank,
// Singtel, PCCW) so a real home broadband line is never penalised.
const DATACENTER_ASN_MARKERS = [
  'amazon', 'aws', 'ec2', 'google', 'digitalocean', 'cloudflare', 'linode',
  'akamai', 'equinix', 'netcup', 'hetzner', 'vultr', 'choopa', 'constant company',
  'zenlayer', 'leaseweb', 'oracle', 'ovh', 'xtom', 'microsoft', 'azure',
  'alibaba', 'tencent', 'huawei', 'ibm', 'ovhcloud', 'gcore', 'hostinger',
  'ionos', 'contabo', 'm247', 'datacamp', 'ipxo', 'packet', 'gocodeit',
  'xenyth', 'as835',
];
const DATACENTER_PTR_MARKERS = ['compute', 'vps', 'server', 'hosting', 'datacenter', '.static.'];

export function scorePurity(row) {
  let score = 100;
  const reasons = [];
  if (row?.residentialProxy) { score = 0; reasons.push('residential_proxy'); }
  if (row?.tor) { score = 0; reasons.push('tor'); }
  if (row?.vpn) { score = 0; reasons.push('vpn'); }
  if (row?.cdn) { score = 0; reasons.push('cdn_or_anycast'); }
  if (row?.hosting) { score -= 50; reasons.push('hosting'); }
  if (row?.proxy) { score -= 30; reasons.push('proxy'); }
  if (row?.mobile) { score -= 10; reasons.push('mobile'); }
  const haystack = `${row?.isp || ''} ${row?.org || ''} ${row?.as || ''}`.toLowerCase();
  const asnHit = row?.datacenterMarker || DATACENTER_ASN_MARKERS.find((marker) => haystack.includes(marker));
  if (asnHit) { score = 0; reasons.push(`asn:${asnHit}`); }
  const ptr = String(row?.reverse || '').toLowerCase();
  const ptrHit = DATACENTER_PTR_MARKERS.find((marker) => ptr.includes(marker));
  if (ptrHit && ptrHit !== '.static.') { score = 0; reasons.push(`ptr:${ptrHit}`); }
  else if (ptrHit) { score = Math.min(score, 50); reasons.push(`ptr:${ptrHit}`); }
  if (!haystack.trim() && !ptr.trim()) {
    score -= 50;
    reasons.push('provider_unknown');
  }
  return { score: Math.max(0, score), reasons };
}

async function lookupPurityBatch(egressIps, { intel = null } = {}) {
  const uniqueIps = [...new Set(egressIps.filter((ip) => net.isIP(ip)))];
  if (uniqueIps.length === 0) return new Map();
  if (!intel) return new Map();
  const rows = await Promise.all(uniqueIps.map((ip) => intel.lookup(ip).catch(() => null)));
  return new Map(rows.filter(Boolean).map((row) => [row.ip, row]));
}

const SERVICE_HEALTH = {
  Claude: {
    url: 'https://api.anthropic.com/v1/models',
    expectedStatus: '401',
  },
  GPT: {
    url: 'https://api.openai.com/v1/models',
    expectedStatus: '401',
  },
};

const REGION_DISPLAY = {
  US: '美国',
  JP: '日本',
  GB: '英国',
  DE: '德国',
  SG: '新加坡',
  HK: '香港',
  KR: '韩国',
  CA: '加拿大',
  FR: '法国',
  NL: '荷兰',
  AU: '澳大利亚',
  IN: '印度',
  TW: '台湾',
  RU: '俄罗斯',
  BR: '巴西',
  ES: '西班牙',
  PT: '葡萄牙',
  IE: '爱尔兰',
  SE: '瑞典',
  FI: '芬兰',
  PH: '菲律宾',
  VN: '越南',
  MY: '马来西亚',
  TH: '泰国',
  ID: '印度尼西亚',
  TR: '土耳其',
  RO: '罗马尼亚',
  HU: '匈牙利',
  SI: '斯洛文尼亚',
  SK: '斯洛伐克',
  HR: '克罗地亚',
  BG: '保加利亚',
  LV: '拉脱维亚',
  LT: '立陶宛',
  EE: '爱沙尼亚',
  UA: '乌克兰',
  KZ: '哈萨克斯坦',
  KG: '吉尔吉斯斯坦',
  LB: '黎巴嫩',
  SY: '叙利亚',
  AE: '阿联酋',
  SA: '沙特阿拉伯',
  JM: '牙买加',
  MX: '墨西哥',
  CO: '哥伦比亚',
  AR: '阿根廷',
  CL: '智利',
  PE: '秘鲁',
  ZA: '南非',
  EG: '埃及',
  NG: '尼日利亚',
  KE: '肯尼亚',
  MA: '摩洛哥',
};

const TIER_DISPLAY = { premium: '高级', standard: '标准' };

function regionLabel(region) {
  const cc = String(region || 'XX').toUpperCase();
  return REGION_DISPLAY[cc] || cc;
}

function sanitizeName(name) {
  return String(name || '')
    .replace(/[:{}\[\],&*#?|<>!=%@`"'\\]/g, '')
    .replace(/\s+/g, '-')
    .slice(0, 62);
}

function unique(values) {
  return [...new Set(values)];
}

function extractEgressIp(body) {
  const raw = String(body || '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    const candidate = parsed.ip || parsed.query || parsed.address;
    if (candidate && net.isIP(String(candidate).trim())) return String(candidate).trim();
  } catch {}
  return net.isIP(raw) ? raw : null;
}

function serviceHealth(service) {
  return SERVICE_HEALTH[service] || { url: NEUTRAL_HEALTH_URL };
}

function serviceRuleMatches(service, rule) {
  const has = (key, values) => (rule[key] || []).some((value) => values.includes(value));
  if (service === 'AntiGravity') {
    return has('domain_suffix', [
      'cloudaicompanion.googleapis.com',
      'cloudcode-pa.googleapis.com',
      'daily-cloudcode-pa.googleapis.com',
      'aisandbox-pa.googleapis.com',
      'aicode.googleapis.com',
      'jetski-webchannel.googleapis.com',
      'optimizationguide-pa.googleapis.com',
      'signaler-pa.clients6.google.com',
    ]) || has('domain_keyword', ['cloudaicompanion', 'cloudcode', 'antigravity']);
  }
  if (service === 'Gemini') {
    return has('domain', ['gemini.google.com', 'oauth2.googleapis.com', 'accounts.google.com']) ||
      has('domain_suffix', [
        'bard.google.com',
        'generativelanguage.googleapis.com',
        'proactivebackend-pa.googleapis.com',
        'alkalimakersuite-pa.googleapis.com',
        'aistudio.google.com',
        'deepmind.com',
        'deepmind.google',
      ]) ||
      has('domain_keyword', ['gemini']);
  }
  if (service === 'Google') {
    return (rule.rule_set || []).includes('geosite-google') ||
      has('domain_suffix', ['google.com', 'googleapis.com', 'gstatic.com']);
  }
  if (service === 'Linux.do') {
    return has('domain_suffix', ['linux.do']);
  }
  if (service === 'AI-Other') {
    return has('domain_suffix', ['workbuddy.ai', 'codebuddy.ai']);
  }
  return false;
}

export function normalizeResidentialConfig(raw) {
  if (!raw || raw.enabled === false) return null;
  if (!Array.isArray(raw.exits) || raw.exits.length === 0) {
    throw new Error('Residential config requires at least one exit');
  }

  const exits = [];
  const ids = new Set();
  for (const [index, item] of raw.exits.entries()) {
    const id = String(item?.id || '').trim();
    if (!/^[A-Za-z0-9_-]{1,24}$/.test(id)) {
      throw new Error(`Residential exit ${index + 1} has an invalid id`);
    }
    if (ids.has(id)) throw new Error(`Duplicate residential exit id '${id}'`);
    ids.add(id);

    const host = String(item?.host || '').trim();
    const username = String(item?.username || '');
    const secret = String(item?.password || '');
    const port = Number(item?.port);
    const expectedIp = item?.expected_ip ? String(item.expected_ip).trim() : null;
    const tier = String(item?.tier || 'premium').trim().toLowerCase();
    const region = String(item?.region || 'XX').trim().toUpperCase();
    const scheme = String(item?.scheme || 'http').trim().toLowerCase();
    if (!host) throw new Error(`Residential exit '${id}' has no host`);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Residential exit '${id}' has an invalid port`);
    }
    // HTTPS proxies commonly authenticate via a token subdomain rather than
    // Basic auth, so credentials are optional for that scheme only.
    if (scheme === 'http' && (!username || !secret)) {
      throw new Error(`Residential exit '${id}' has incomplete credentials`);
    }
    if ((username && !secret) || (secret && !username)) {
      throw new Error(`Residential exit '${id}' has incomplete credentials`);
    }
    if (expectedIp && !net.isIP(expectedIp)) {
      throw new Error(`Residential exit '${id}' has an invalid expected_ip`);
    }
    if (!VALID_TIERS.has(tier)) {
      throw new Error(`Residential exit '${id}' has an invalid tier '${tier}' (must be premium or standard)`);
    }
    if (!VALID_SCHEMES.has(scheme)) {
      throw new Error(`Residential exit '${id}' has an invalid scheme '${scheme}' (must be http or https)`);
    }

    exits.push({ id, host, port, username, secret, expectedIp, tier, region, scheme });
  }

  const premiumServices = unique((raw.premium_services || []).map((s) => String(s).trim()).filter(Boolean));
  const standardServices = unique((raw.standard_services || []).map((s) => String(s).trim()).filter(Boolean));
  const standardMaxExits = Math.max(1, Math.floor(Number(raw.standard_max_exits) || DEFAULT_STANDARD_MAX_EXITS));
  const premiumRelayGroups = unique((raw.premium_relay_groups || []).map((s) => String(s).trim()).filter(Boolean));

  const probeUrl = String(raw.probe_url || DEFAULT_PROBE_URL);
  try {
    new URL(probeUrl);
  } catch {
    throw new Error('Residential probe_url is not a valid URL');
  }

  return {
    enabled: true,
    relayGroup: sanitizeName(raw.relay_group || DEFAULT_RELAY_GROUP) || DEFAULT_RELAY_GROUP,
    premiumRelayGroup: sanitizeName(raw.premium_relay_group || DEFAULT_PREMIUM_RELAY_GROUP) || DEFAULT_PREMIUM_RELAY_GROUP,
    premiumRelayGroups,
    probeUrl,
    probeTargets: Array.isArray(raw.probe_targets) && raw.probe_targets.length > 0
      ? raw.probe_targets.map((target) => ({
        url: String(target.url || '').trim(),
        kind: String(target.kind || 'status').trim(),
        expectedStatus: Number(target.expected_status || 200),
        expectedText: target.expected_text ? String(target.expected_text) : '',
      })).filter((target) => target.url)
      : DEFAULT_CONNECTIVITY_TARGETS.map((target, index) => ({
        url: index === 0 ? probeUrl : target.url,
        kind: target.kind,
        expectedStatus: target.expected_status || 200,
        expectedText: target.expected_text || '',
      })),
    connectivityMinTargets: Math.max(1, Math.min(
      Number(raw.connectivity_min_targets) || 2,
      DEFAULT_CONNECTIVITY_TARGETS.length,
    )),
    probeTimeoutMs: Math.max(1000, Number(raw.probe_timeout_ms) || DEFAULT_PROBE_TIMEOUT_MS),
    exits,
    premiumServices,
    standardServices,
    standardMaxExits,
  };
}

export function loadResidentialConfig(configPath, rawJson = '') {
  let raw;
  if (rawJson) {
    try {
      raw = JSON.parse(rawJson);
    } catch (err) {
      throw new Error(`GNS_RESIDENTIAL_JSON is not valid JSON: ${err.message}`);
    }
  } else if (configPath && fs.existsSync(configPath)) {
    raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } else {
    return null;
  }
  return normalizeResidentialConfig(raw);
}

const DEFAULT_PROBE_CONCURRENCY = 8;
const DEFAULT_PROBE_ATTEMPTS = 3;

async function probeOneExit(config, exit, fetchImpl) {
  const startedAt = Date.now();
  let agent = null;
  try {
    const auth = exit.username
      ? `${encodeURIComponent(exit.username)}:${encodeURIComponent(exit.secret)}@`
      : '';
    agent = new ProxyAgent(`${exit.scheme}://${auth}${exit.host}:${exit.port}`);
    const targetChecks = [];
    let egressIp = null;
    for (const target of config.probeTargets) {
      try {
        const response = await fetchImpl(target.url, {
          dispatcher: agent,
          headers: {
            accept: 'application/json,text/plain',
            'user-agent': 'ur-residential-probe/1.0',
          },
          redirect: 'follow',
          signal: AbortSignal.timeout(config.probeTimeoutMs),
        });
        const body = await response.text();
        const observedIp = target.kind === 'ip' ? extractEgressIp(body) : null;
        if (observedIp && !egressIp) egressIp = observedIp;
        const passed = response.ok && (
          target.kind === 'ip' ? Boolean(observedIp) :
            target.kind === 'body' ? body.includes(target.expectedText) :
              response.status === target.expectedStatus
        );
        targetChecks.push({ url: target.url, kind: target.kind, ok: passed, status: response.status });
      } catch (error) {
        targetChecks.push({ url: target.url, kind: target.kind, ok: false, error: error?.name || 'error' });
      }
    }
    const passedTargets = targetChecks.filter((target) => target.ok).length;
    const latencyMs = Date.now() - startedAt;
    if (!egressIp) return { id: exit.id, ok: false, latency_ms: latencyMs, target_checks: targetChecks, error: 'egress_ip_unavailable' };
    if (exit.expectedIp && egressIp !== exit.expectedIp) {
      return { id: exit.id, ok: false, egress_ip: egressIp, latency_ms: latencyMs, target_checks: targetChecks, error: 'egress_ip_mismatch' };
    }
    if (passedTargets < config.connectivityMinTargets) {
      return { id: exit.id, ok: false, egress_ip: egressIp, latency_ms: latencyMs, target_checks: targetChecks, error: 'connectivity_below_threshold' };
    }
    return {
      id: exit.id,
      ok: true,
      egress_ip: egressIp,
      latency_ms: latencyMs,
      target_checks: targetChecks,
      connectivity_score: Math.round((passedTargets / targetChecks.length) * 100),
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const error = err?.name === 'TimeoutError' ? 'timeout' : 'connection_failed';
    return { id: exit.id, ok: false, latency_ms: latencyMs, error };
  } finally {
    if (agent) await agent.close().catch(() => {});
  }
}

// Residential gateways usually run one HTTP CONNECT worker per exit, so
// firing every exit at once makes the slow ones time out even though they
// work individually. Bounded concurrency plus a couple of retries per exit
// keeps a cold handshake from dropping a working exit.
export async function probeResidentialExits(config, {
  fetchImpl = fetch,
  concurrency = DEFAULT_PROBE_CONCURRENCY,
  attempts = DEFAULT_PROBE_ATTEMPTS,
  intel = null,
} = {}) {
  if (!config?.enabled) return [];
  const queue = config.exits.map((exit, index) => ({ exit, index }));
  const results = new Array(queue.length);
  let cursor = 0;

  async function worker() {
    while (cursor < queue.length) {
      const { exit, index } = queue[cursor];
      cursor += 1;
      let probe = null;
      for (let attempt = 1; attempt <= attempts; attempt += 1) {
        probe = await probeOneExit(config, exit, fetchImpl);
        if (probe.ok) break;
        if (attempt < attempts) {
          await new Promise((resolve) => setTimeout(resolve, 400 * attempt));
        }
      }
      results[index] = probe;
    }
  }

  const workers = Math.max(1, Math.min(concurrency, queue.length));
  await Promise.all(Array.from({ length: workers }, () => worker()));

  const passed = results.filter((item) => item.ok && item.egress_ip);
  const egressCounts = new Map();
  for (const item of passed) egressCounts.set(item.egress_ip, (egressCounts.get(item.egress_ip) || 0) + 1);
  const purityRows = await lookupPurityBatch(passed.map((item) => item.egress_ip), { intel });
  return results.map((item) => {
    if (!item.ok) return item;
    const row = purityRows.get(item.egress_ip);
    if (!row) return { ...item, purity: null };
    const sharedExitCount = egressCounts.get(item.egress_ip) || 1;
    const { score: baseScore, reasons: baseReasons } = scorePurity(row);
    const reasons = [...baseReasons];
    const score = Math.max(0, baseScore - Math.min(40, (sharedExitCount - 1) * 20));
    if (sharedExitCount > 1) reasons.push(`shared_egress:${sharedExitCount}`);
    return {
      ...item,
      purity: {
        score,
        reasons,
        isp: row.isp || row.org || null,
        hosting: Boolean(row.hosting),
        proxy: Boolean(row.proxy),
        mobile: Boolean(row.mobile),
        residential_proxy: Boolean(row.residentialProxy),
        vpn: Boolean(row.vpn),
        tor: Boolean(row.tor),
        cdn: Boolean(row.cdn),
        reverse: row.reverse || '',
        asn: row.asn || null,
        sources: row.sources || {},
        shared_egress_count: sharedExitCount,
        open_verdict: row.openVerdict || '',
        open_sources: row.openSources || [],
        datacenter_marker: row.datacenterMarker || '',
      },
    };
  });
}

function eligibleExits(config, probes) {
  if (!Array.isArray(probes)) return config.exits;
  const byId = new Map(probes.filter((item) => item?.ok).map((item) => [item.id, item]));
  const passed = config.exits.filter((exit) => byId.has(exit.id));

  // Premium exits are hand-picked fixed residential IPs: keep every one that
  // passed the egress check. Standard exits are a large dynamic pool, so rank
  // by purity (non-datacenter, non-proxy) then latency and keep only the top N.
  const premium = passed.filter((exit) => exit.tier === 'premium');
  const standard = passed
    .filter((exit) => exit.tier === 'standard')
    .map((exit) => ({ exit, probe: byId.get(exit.id) }))
    .filter(({ probe }) => !probe.purity?.reasons?.some((reason) =>
      reason === 'hosting' || reason === 'proxy' || reason === 'mobile' ||
      reason === 'residential_proxy' || reason === 'vpn' || reason === 'tor' ||
      reason === 'cdn_or_anycast' || reason.startsWith('asn:') || reason.startsWith('ptr:')))
    .sort((a, b) => {
      // Purity score first (higher is cleaner, null ranks last), then latency.
      const aScore = a.probe.purity?.score ?? -1;
      const bScore = b.probe.purity?.score ?? -1;
      if (aScore !== bScore) return bScore - aScore;
      return (a.probe.latency_ms || 0) - (b.probe.latency_ms || 0);
    })
    // A dynamic pool can surface the same egress IP twice; keep only one.
    .filter((item, index, all) => all.findIndex((other) => other.probe.egress_ip === item.probe.egress_ip) === index)
    .slice(0, config.standardMaxExits)
    .map((item) => item.exit);

  return [...premium, ...standard];
}

export function selectEligibleStandardExits(config, probes) {
  const normalized = config?.enabled ? config : normalizeResidentialConfig(config);
  if (!normalized) return [];
  return eligibleExits(normalized, probes).filter((exit) => exit.tier === 'standard');
}

function buildTierPlan(exits, tier) {
  const tierExits = exits.filter((exit) => exit.tier === tier);
  if (tierExits.length === 0) return null;

  const byRegion = new Map();
  for (const exit of tierExits) {
    if (!byRegion.has(exit.region)) byRegion.set(exit.region, []);
    byRegion.get(exit.region).push(exit);
  }

  const regions = [...byRegion.entries()].map(([region, list]) => ({
    region,
    exits: list,
    groupName: sanitizeName(`家宽-${regionLabel(region)}${TIER_DISPLAY[tier]}-自动`),
  }));

  const topName = regions.length > 1
    ? sanitizeName(`家宽-${TIER_DISPLAY[tier]}-自动`)
    : regions[0].groupName;

  return { regions, topName, multiRegion: regions.length > 1 };
}

export function summarizeResidential(config, probes = null) {
  if (!config?.enabled) {
    return {
      enabled: false,
      configured_exits: 0,
      passed_exits: 0,
      exits: [],
      premium_services: [],
      standard_services: [],
    };
  }
  const byId = new Map((probes || []).map((item) => [item.id, item]));
  const exits = config.exits.map((exit) => {
    const result = byId.get(exit.id);
    return {
      id: exit.id,
      tier: exit.tier,
      region: exit.region,
      expected_ip: exit.expectedIp,
      scheme: exit.scheme,
      ...(result || {}),
    };
  });
  return {
    enabled: true,
    relay_group: config.relayGroup,
    configured_exits: config.exits.length,
    passed_exits: exits.filter((item) => item.ok).length,
    exits,
    premium_services: config.premiumServices,
    standard_services: config.standardServices,
  };
}

function buildHttpOutboundFields(exit) {
  const fields = {};
  if (exit.username) {
    fields.username = exit.username;
    fields.password = exit.secret;
  }
  return fields;
}

function relayMembers(config, normalized, premium, excludeNames = null) {
  const proxyNames = new Set(config.proxies.map((proxy) => proxy.name));
  if (premium && normalized.premiumRelayGroups.length > 0) {
    const pool = new Set();
    for (const groupName of normalized.premiumRelayGroups) {
      const group = config['proxy-groups'].find((g) => g.name === groupName);
      for (const member of group?.proxies || []) {
        if (proxyNames.has(member)) pool.add(member);
      }
    }
    if (pool.size > 0) return [...pool];
  }
  const excluded = excludeNames instanceof Set ? excludeNames : null;
  return [...proxyNames].filter((name) => !excluded || !excluded.has(name));
}

function relayOutbounds(config, normalized, premium, excludeTags = null) {
  const tags = new Set(config.outbounds.map((outbound) => outbound.tag));
  if (premium && normalized.premiumRelayGroups.length > 0) {
    const pool = new Set();
    for (const groupName of normalized.premiumRelayGroups) {
      const group = config.outbounds.find((o) => o.tag === groupName);
      for (const member of group?.outbounds || []) {
        if (tags.has(member)) pool.add(member);
      }
    }
    if (pool.size > 0) return [...pool];
  }
  const excluded = excludeTags instanceof Set ? excludeTags : null;
  return [...tags].filter((tag) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(
    config.outbounds.find((o) => o.tag === tag)?.type || ''
  )).filter((tag) => !excluded || !excluded.has(tag));
}

export function applyMihomoResidential(config, { residential, probes = null, relayPool = null } = {}) {
  const normalized = residential?.enabled ? residential : normalizeResidentialConfig(residential);
  if (!normalized) return config;

  const exits = eligibleExits(normalized, probes);
  if (exits.length === 0) {
    if (!Array.isArray(probes)) return config;
    const output = structuredClone(config);
    const configuredServices = unique([...normalized.premiumServices, ...normalized.standardServices]);
    for (const service of configuredServices) {
      const top = output['proxy-groups'].find((group) => group.name === service);
      if (top) top.proxies = ['REJECT'];
    }
    return output;
  }

  const output = structuredClone(config);
  const existingProxyNames = new Set(output.proxies.map((proxy) => proxy.name));
  const groupNames = new Set(output['proxy-groups'].map((group) => group.name));

  // The relay group is the first hop of every home exit. When a relay pool
  // is supplied it replaces the legacy airport members: the free nodes are
  // injected into `proxies` first, so the group snapshot below picks them up
  // instead of the airport feed.
  const relayPoolProxies = Array.isArray(relayPool?.mihomoProxies) ? relayPool.mihomoProxies : [];
  if (relayPoolProxies.length > 0) {
    for (const proxy of relayPoolProxies) {
      if (existingProxyNames.has(proxy.name)) continue;
      existingProxyNames.add(proxy.name);
      output.proxies.push(structuredClone(proxy));
    }
  }

  if (!groupNames.has(normalized.relayGroup)) {
    const relayMembers = relayPoolProxies.length > 0
      ? relayPoolProxies
        .map((proxy) => proxy.name)
        .filter((name) => existingProxyNames.has(name))
      : output.proxies.map((proxy) => proxy.name);
    const relayGroup = {
      name: normalized.relayGroup,
      type: 'url-test',
      lazy: false,
      url: NEUTRAL_HEALTH_URL,
      interval: 600,
      tolerance: 150,
      proxies: relayMembers,
    };
    const anchor = output['proxy-groups'].findIndex((group) => group.name === '自动选择');
    output['proxy-groups'].splice(anchor >= 0 ? anchor + 1 : 0, 0, relayGroup);
    groupNames.add(relayGroup.name);
  }

  // The premium relay keeps its own strict pool. It must never absorb the
  // free relay members: those are the generic first hop of the standard
  // exits, and mixing them into the premium path would downgrade the
  // dedicated provider chain.
  const freeRelayNames = new Set(relayPoolProxies.map((proxy) => proxy.name));
  const premiumMembers = normalized.premiumRelayGroups.length > 0
    ? relayMembers(output, normalized, true, freeRelayNames)
    : [];
  if (normalized.premiumRelayGroups.length > 0
      && normalized.premiumRelayGroup !== normalized.relayGroup
      && !groupNames.has(normalized.premiumRelayGroup)
      && premiumMembers.length > 0) {
    output['proxy-groups'].push({
      name: normalized.premiumRelayGroup,
      type: 'url-test',
      lazy: false,
      url: NEUTRAL_HEALTH_URL,
      interval: 600,
      tolerance: 150,
      proxies: premiumMembers,
    });
    groupNames.add(normalized.premiumRelayGroup);
  }

  const homeProxyById = new Map();
  for (const exit of exits) {
    const name = sanitizeName(`家宽-${exit.id}`);
    if (existingProxyNames.has(name) || groupNames.has(name)) {
      throw new Error(`Residential proxy name collision: '${name}'`);
    }
    existingProxyNames.add(name);
    homeProxyById.set(exit.id, name);
    output.proxies.push({
      name,
      type: 'http',
      server: exit.host,
      port: exit.port,
      ...buildHttpOutboundFields(exit),
      ...(exit.scheme === 'https' ? { tls: true, 'skip-cert-verify': true } : {}),
      'dialer-proxy': exit.tier === 'premium' && groupNames.has(normalized.premiumRelayGroup)
        ? normalized.premiumRelayGroup
        : normalized.relayGroup,
      udp: false,
    });
  }

  const tierTopNames = {};
  for (const tier of ['premium', 'standard']) {
    const plan = buildTierPlan(exits, tier);
    if (!plan) continue;
    for (const region of plan.regions) {
      const members = region.exits.map((e) => homeProxyById.get(e.id)).filter(Boolean);
      if (members.length === 0) continue;
      if (!groupNames.has(region.groupName)) {
        output['proxy-groups'].push({
          name: region.groupName,
          type: 'url-test',
          lazy: false,
          url: NEUTRAL_HEALTH_URL,
          interval: 600,
          tolerance: 250,
          proxies: members,
        });
        groupNames.add(region.groupName);
      }
    }
    if (plan.multiRegion && !groupNames.has(plan.topName)) {
      output['proxy-groups'].push({
        name: plan.topName,
        type: 'url-test',
        lazy: false,
        url: NEUTRAL_HEALTH_URL,
        interval: 600,
        tolerance: 250,
        proxies: plan.regions.map((r) => r.groupName),
      });
      groupNames.add(plan.topName);
    }
    tierTopNames[tier] = plan.topName;
  }

  const allServices = unique([...normalized.premiumServices, ...normalized.standardServices]);
  for (const service of allServices) {
    const top = output['proxy-groups'].find((group) => group.name === service);
    if (!top) continue;

    const pool = [];
    if (normalized.premiumServices.includes(service) && tierTopNames.premium) pool.push(tierTopNames.premium);
    if (normalized.standardServices.includes(service) && tierTopNames.standard) pool.push(tierTopNames.standard);
    if (pool.length === 0) {
      top.proxies = ['REJECT'];
      continue;
    }

    const fallbackName = sanitizeName(`家宽-${service}-保底`);
    const health = serviceHealth(service);
    const fallbackGroup = {
      name: fallbackName,
      type: 'fallback',
      lazy: false,
      url: health.url,
      ...(health.expectedStatus ? { 'expected-status': health.expectedStatus } : {}),
      interval: 600,
      tolerance: 250,
      proxies: unique(pool),
    };

    output['proxy-groups'].push(fallbackGroup);
    top.proxies = [fallbackName];
  }

  return output;
}

export function applySingBoxResidential(config, { residential, probes = null, relayPool = null } = {}) {
  const normalized = residential?.enabled ? residential : normalizeResidentialConfig(residential);
  if (!normalized) return config;

  const exits = eligibleExits(normalized, probes);
  if (exits.length === 0) {
    if (!Array.isArray(probes)) return config;
    const output = structuredClone(config);
    const configuredServices = unique([...normalized.premiumServices, ...normalized.standardServices]);
    for (const service of configuredServices) {
      for (const rule of output.route?.rules || []) {
        if (rule.outbound === service || (rule.action === 'reject' && serviceRuleMatches(service, rule))) {
          delete rule.outbound;
          rule.action = 'reject';
        }
      }
    }
    return output;
  }

  const output = structuredClone(config);
  const tags = new Set(output.outbounds.map((outbound) => outbound.tag));
  const groups = new Set(output.outbounds
    .filter((outbound) => outbound.type === 'selector' || outbound.type === 'urltest')
    .map((outbound) => outbound.tag));

  // Same rule as the mihomo path: the relay pool replaces the legacy airport
  // members of the first-hop group.
  const relayPoolOutbounds = Array.isArray(relayPool?.singBoxOutbounds) ? relayPool.singBoxOutbounds : [];
  if (relayPoolOutbounds.length > 0) {
    for (const outbound of relayPoolOutbounds) {
      if (tags.has(outbound.tag)) continue;
      tags.add(outbound.tag);
      output.outbounds.push(structuredClone(outbound));
    }
  }

  if (!groups.has(normalized.relayGroup)) {
    const relayMembers = relayPoolOutbounds.length > 0
      ? relayPoolOutbounds
        .map((outbound) => outbound.tag)
        .filter((tag) => tags.has(tag))
      : output.outbounds
        .filter((outbound) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(outbound.type))
        .map((outbound) => outbound.tag);
    if (relayMembers.length === 0) return output;
    const relayGroup = {
      type: 'urltest',
      tag: normalized.relayGroup,
      outbounds: relayMembers,
      url: NEUTRAL_HEALTH_URL,
      interval: '10m',
      idle_timeout: '10m',
      tolerance: 150,
    };
    const anchor = output.outbounds.findIndex((outbound) => outbound.tag === '自动选择');
    output.outbounds.splice(anchor >= 0 ? anchor + 1 : 0, 0, relayGroup);
    groups.add(relayGroup.tag);
  }

  const freeRelayTags = new Set(relayPoolOutbounds.map((outbound) => outbound.tag));
  const premiumMembers = normalized.premiumRelayGroups.length > 0
    ? relayOutbounds(output, normalized, true, freeRelayTags)
    : [];
  if (normalized.premiumRelayGroups.length > 0
      && normalized.premiumRelayGroup !== normalized.relayGroup
      && !groups.has(normalized.premiumRelayGroup)
      && premiumMembers.length > 0) {
    output.outbounds.push({
      type: 'urltest',
      tag: normalized.premiumRelayGroup,
      outbounds: premiumMembers,
      url: NEUTRAL_HEALTH_URL,
      interval: '10m',
      idle_timeout: '10m',
      tolerance: 150,
    });
    groups.add(normalized.premiumRelayGroup);
  }

  const homeTagById = new Map();
  for (const exit of exits) {
    const tag = sanitizeName(`家宽-${exit.id}`);
    if (tags.has(tag)) throw new Error(`Residential outbound name collision: '${tag}'`);
    tags.add(tag);
    homeTagById.set(exit.id, tag);
    output.outbounds.push({
      type: 'http',
      tag,
      server: exit.host,
      server_port: exit.port,
      ...buildHttpOutboundFields(exit),
      ...(exit.scheme === 'https' ? { tls: { enabled: true, insecure: true } } : {}),
      detour: exit.tier === 'premium' && groups.has(normalized.premiumRelayGroup)
        ? normalized.premiumRelayGroup
        : normalized.relayGroup,
    });
  }

  const tierTopTags = {};
  for (const tier of ['premium', 'standard']) {
    const plan = buildTierPlan(exits, tier);
    if (!plan) continue;
    for (const region of plan.regions) {
      const members = region.exits.map((e) => homeTagById.get(e.id)).filter(Boolean);
      if (members.length === 0) continue;
      if (!groups.has(region.groupName)) {
        output.outbounds.push({
          type: 'urltest',
          tag: region.groupName,
          outbounds: members,
          url: NEUTRAL_HEALTH_URL,
          interval: '10m',
          idle_timeout: '10m',
          tolerance: 250,
        });
        groups.add(region.groupName);
      }
    }
    if (plan.multiRegion && !groups.has(plan.topName)) {
      output.outbounds.push({
        type: 'urltest',
        tag: plan.topName,
        outbounds: plan.regions.map((r) => r.groupName),
        url: NEUTRAL_HEALTH_URL,
        interval: '10m',
        idle_timeout: '10m',
        tolerance: 250,
      });
      groups.add(plan.topName);
    }
    tierTopTags[tier] = plan.topName;
  }

  const allServices = unique([...normalized.premiumServices, ...normalized.standardServices]);
  for (const service of allServices) {
    const pool = [];
    if (normalized.premiumServices.includes(service) && tierTopTags.premium) pool.push(tierTopTags.premium);
    if (normalized.standardServices.includes(service) && tierTopTags.standard) pool.push(tierTopTags.standard);
    if (pool.length === 0) {
      for (const rule of output.route?.rules || []) {
        if (rule.outbound === service || (rule.action === 'reject' && serviceRuleMatches(service, rule))) {
          delete rule.outbound;
          rule.action = 'reject';
        }
      }
      continue;
    }

    const fallbackTag = sanitizeName(`家宽-${service}-保底`);
    const top = output.outbounds.find((outbound) => outbound.tag === service);

    if (top) {
      const fallbackGroup = {
        type: 'urltest',
        tag: fallbackTag,
        outbounds: unique(pool),
        url: NEUTRAL_HEALTH_URL,
        interval: '10m',
        idle_timeout: '10m',
        tolerance: 250,
      };
      output.outbounds.push(fallbackGroup);
      top.outbounds = [fallbackTag];
      top.default = fallbackTag;
      continue;
    }

    const fallbackGroup = {
      type: 'urltest',
      tag: fallbackTag,
      outbounds: [...pool],
      url: NEUTRAL_HEALTH_URL,
      interval: '10m',
      idle_timeout: '10m',
      tolerance: 250,
    };
    const selector = {
      type: 'selector',
      tag: service,
      outbounds: [fallbackTag],
      default: fallbackTag,
    };
    output.outbounds.push(fallbackGroup, selector);
    for (const rule of output.route?.rules || []) {
      if (rule.action === 'reject' && serviceRuleMatches(service, rule)) {
        delete rule.action;
        rule.outbound = service;
      }
    }
  }

  return output;
}
