import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import yaml from 'js-yaml';
import { Agent, ProxyAgent, fetch } from 'undici';

import { Parser } from './parser.mjs';
import { Normalizer } from './normalizer.mjs';
import { scorePurity } from './residential.mjs';

// The free pool reuses the residential purity scorer so both paths apply the
// same evidence rules to datacenter, proxy, VPN, Tor and CDN signals.
export { scorePurity as scoreFreePurity };

export const FREE_POOL_DEFAULTS = {
  poolSize: 500,
  publishSize: 100,
  perSourceLimit: 200,
  probeTimeoutMs: 10000,
  delayTimeoutMs: 8000,
  connectivityMinTargets: 2,
  concurrency: 8,
  attempts: 2,
  screenLimit: 2500,
  screenDeadlineMs: 420000,
};

const DEFAULT_PROBE_TARGETS = [
  { url: 'https://api.ipify.org?format=json', kind: 'ip' },
  { url: 'https://www.gstatic.com/generate_204', kind: 'status', expectedStatus: 204 },
  { url: 'https://api.github.com/meta', kind: 'body', expectedText: 'verifiable_password_authentication' },
];
const DELAY_TEST_URL = 'https://www.gstatic.com/generate_204';

// Purity reasons that disqualify a node from publication outright.
//
// A free public node is datacenter-hosted by nature, so "hosting" or a
// datacenter ASN is a ranking signal, not a rejection reason. Tor exit nodes
// and tagged residential proxies are rejected on principle: they are either
// actively harmful to route traffic through or are paid shared proxies sold
// under a free label.
const DEFAULT_EXCLUDE_REASONS = [
  'tor',
  'cdn_or_anycast',
  'residential_proxy',
];

// Free feeds decorate node names with subscription metadata ("remaining
// traffic", "reset date", "plan expiry"). Those entries are not usable nodes.
// Unlike the general normalizer this filter must not match on "http", because
// many legitimate free nodes carry an http scheme or URL in their label.
const FREE_JUNK_REGEX = /剩余|流量|重置|到期|过期|官网|最新|更新|订阅|套餐|群|频道|通知|公告|说明|请更新|Expire|Traffic|Reset|Valid/i;

const COUNTRY_DISPLAY = {
  US: '美国', JP: '日本', GB: '英国', DE: '德国', SG: '新加坡', HK: '香港',
  KR: '韩国', CA: '加拿大', FR: '法国', NL: '荷兰', AU: '澳大利亚', IN: '印度',
  TW: '台湾', RU: '俄罗斯', BR: '巴西', ES: '西班牙', PT: '葡萄牙', IE: '爱尔兰',
  SE: '瑞典', FI: '芬兰', PH: '菲律宾', VN: '越南', MY: '马来西亚', TH: '泰国',
  ID: '印度尼西亚', TR: '土耳其', RO: '罗马尼亚', HU: '匈牙利', SI: '斯洛文尼亚',
  SK: '斯洛伐克', HR: '克罗地亚', BG: '保加利亚', LV: '拉脱维亚', LT: '立陶宛',
  EE: '爱沙尼亚', UA: '乌克兰', KZ: '哈萨克斯坦', AE: '阿联酋', SA: '沙特阿拉伯',
  JM: '牙买加', MX: '墨西哥', CO: '哥伦比亚', AR: '阿根廷', CL: '智利', PE: '秘鲁',
  ZA: '南非', EG: '埃及', NG: '尼日利亚', KE: '肯尼亚', MA: '摩洛哥',
};

function sanitizeName(name) {
  return String(name || '')
    .replace(/[:{}\[\],&*#?|<>!=%@`"'\\]/g, '')
    .replace(/\s+/g, '-')
    .slice(0, 62);
}

function isValidIp(text) {
  if (!text) return false;
  return net.isIP(String(text).trim()) !== 0;
}

function extractEgressIp(body) {
  if (!body) return null;
  const trimmed = String(body).trim();
  if (isValidIp(trimmed)) return trimmed;
  const match = trimmed.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
  if (match && isValidIp(match[1])) return match[1];
  try {
    const parsed = JSON.parse(trimmed);
    for (const key of ['ip', 'query', 'origin', 'address']) {
      if (typeof parsed?.[key] === 'string' && isValidIp(parsed[key])) return parsed[key];
    }
  } catch {
    // Not JSON; fall through.
  }
  return null;
}

export function countryLabel(countryCode) {
  const cc = String(countryCode || '').trim().toUpperCase();
  if (!cc || cc === 'XX') return '未知地区';
  return COUNTRY_DISPLAY[cc] || cc;
}

/**
 * Free feeds publish many names for the same endpoint, so a shared exit is
 * normal. The penalty is logarithmic: it separates "one extra alias" from
 * "forty aliases of the same exit" without flattening every score to zero.
 */
export function sharedEgressPenalty(sharedExitCount) {
  const count = Math.max(1, Number(sharedExitCount) || 1);
  return Math.min(30, Math.round(Math.log2(count) * 6));
}

/**
 * Normalizes a free-feed node. Only subscription metadata labels are rejected;
 * the fingerprint is still derived with the shared HMAC helper so raw
 * credentials never reach logs or public status documents.
 */
export function normalizeFreeNode(rawNode, sourcePrefix, sourceId) {
  if (!rawNode || typeof rawNode !== 'object') return { valid: false };
  const originalName = String(rawNode.name || '').trim();
  if (!originalName || FREE_JUNK_REGEX.test(originalName)) return { valid: false };
  if (!rawNode.server || !rawNode.port || !rawNode.type) return { valid: false };

  const portNum = Number(rawNode.port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return { valid: false };

  const node = structuredClone(rawNode);
  node.port = portNum;
  node.udp = true;
  node.name = `${sourcePrefix} ${originalName.replace(/[\s\t]+/g, ' ')}`.trim();

  return {
    valid: true,
    meta: {
      fingerprint: Normalizer.calculateFingerprint(node),
      sourceId,
      originalName,
      sourceName: node.name,
      proxyDict: node,
    },
  };
}

export function normalizeFreePoolConfig(raw) {
  if (!raw || raw.enabled === false) return null;
  const sources = Array.isArray(raw.sources) ? raw.sources : [];
  const usable = sources.filter((source) => source && source.enabled !== false && source.url);
  if (usable.length === 0) {
    throw new Error('Free node pool requires at least one enabled source');
  }
  const poolSize = Math.max(1, Math.floor(Number(raw.pool_size) || FREE_POOL_DEFAULTS.poolSize));
  const publishSize = Math.max(1, Math.floor(Number(raw.publish_size) || FREE_POOL_DEFAULTS.publishSize));
  if (publishSize > poolSize) {
    throw new Error('Free node pool publish_size cannot exceed pool_size');
  }
  const perSourceLimit = Math.max(1, Math.floor(Number(raw.per_source_limit) || FREE_POOL_DEFAULTS.perSourceLimit));
  // The pool can never hold more than the sum of the per-source quotas.
  const effectivePoolSize = Math.min(poolSize, usable.length * perSourceLimit);
  const effectivePublishSize = Math.min(publishSize, effectivePoolSize);
  const probeTimeoutMs = Math.max(1000, Number(raw.probe_timeout_ms) || FREE_POOL_DEFAULTS.probeTimeoutMs);
  const delayTimeoutMs = Math.max(1000, Number(raw.delay_timeout_ms) || FREE_POOL_DEFAULTS.delayTimeoutMs);
  const connectivityMinTargets = Math.max(1, Math.min(
    Number(raw.connectivity_min_targets) || FREE_POOL_DEFAULTS.connectivityMinTargets,
    DEFAULT_PROBE_TARGETS.length,
  ));
  const concurrency = Math.max(1, Math.min(16, Number(raw.concurrency) || FREE_POOL_DEFAULTS.concurrency));
  const attempts = Math.max(1, Math.min(5, Number(raw.attempts) || FREE_POOL_DEFAULTS.attempts));
  const screenLimit = Math.max(1, Math.floor(Number(raw.screen_limit) || FREE_POOL_DEFAULTS.screenLimit));
  const screenDeadlineMs = Math.max(30000, Number(raw.screen_deadline_ms) || FREE_POOL_DEFAULTS.screenDeadlineMs);
  const maxPerEgress = Math.max(1, Math.min(20, Number(raw.max_per_egress) || 1));
  const cnProbeEnabled = raw.cn_probe_enabled !== false;
  const cnRequireReachable = raw.cn_require_reachable !== false;
  const cnProbeCount = Math.max(1, Math.min(5, Number(raw.cn_probe_count) || 2));
  const cnMaxEndpoints = Math.max(1, Math.min(250, Number(raw.cn_max_endpoints) || 110));
  const cnConcurrency = Math.max(1, Math.min(8, Number(raw.cn_concurrency) || 4));
  // Reasons that disqualify a node outright. The defaults mirror the
  // residential screening rules that are already proven in production:
  // datacenter ASN markers, proxy/VPN/Tor/CDN evidence and public proxy
  // listings are never published.
  const excludeReasons = Array.isArray(raw.exclude_reasons)
    ? raw.exclude_reasons.map((reason) => String(reason)).filter(Boolean)
    : DEFAULT_EXCLUDE_REASONS;
  const probeTargets = Array.isArray(raw.probe_targets) && raw.probe_targets.length > 0
    ? raw.probe_targets
      .map((target) => ({
        url: String(target.url || '').trim(),
        kind: String(target.kind || 'status').trim(),
        expectedStatus: Number(target.expected_status || 200),
        expectedText: target.expected_text ? String(target.expected_text) : '',
      }))
      .filter((target) => target.url)
    : DEFAULT_PROBE_TARGETS.map((target) => ({ ...target }));

  return {
    enabled: true,
    sources: usable.map((source, index) => ({
      id: String(source.id || `free-${index + 1}`).trim(),
      name: String(source.name || source.id || '').trim(),
      url: String(source.url).trim(),
      prefix: String(source.prefix || `[FREE-${index + 1}]`),
      skipCertVerify: Boolean(source.skip_cert_verify),
    })),
    poolSize,
    publishSize,
    perSourceLimit,
    effectivePoolSize,
    effectivePublishSize,
    probeTimeoutMs,
    delayTimeoutMs,
    connectivityMinTargets,
    concurrency,
    attempts,
    screenLimit,
    screenDeadlineMs,
    maxPerEgress,
    cnProbeEnabled,
    cnRequireReachable,
    // Raw Globalping probes remain advisory. Only the real mainland Mihomo
    // stage opts into cnFullProbeRequired when publishing its results.
    cnFullProbeRequired: raw.cn_full_probe_required === true,
    cnProbeCount,
    cnMaxEndpoints,
    cnConcurrency,
    excludeReasons,
    probeTargets,
  };
}

export function loadFreePoolConfig(configPath, rawJson = '') {
  let raw;
  if (rawJson) {
    try {
      raw = JSON.parse(rawJson);
    } catch (err) {
      throw new Error(`GNS_FREE_POOL_JSON is not valid JSON: ${err.message}`);
    }
  } else if (configPath && fs.existsSync(configPath)) {
    raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } else {
    return null;
  }
  return normalizeFreePoolConfig(raw);
}

function resolveProxyUrl() {
  const fromEnv = process.env.GNS_FREE_POOL_PROXY
    || process.env.HTTPS_PROXY
    || process.env.https_proxy
    || '';
  return fromEnv.trim();
}

async function fetchText(url, skipVerify) {
  const dispatcher = skipVerify ? new Agent({ connect: { rejectUnauthorized: false } }) : undefined;
  const proxyUrl = resolveProxyUrl();
  let proxyAgent = null;
  try {
    // Public feeds reset connections often enough that a single attempt drops
    // a whole source, so a failed attempt is retried with a short backoff.
    let lastError = null;
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      try {
        const response = await fetch(url, {
          dispatcher: proxyAgent || dispatcher,
          headers: {
            'User-Agent': 'clash-verge/v2.0.0 mihomo/1.19.34',
            Accept: '*/*',
          },
          signal: AbortSignal.timeout(30000),
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return await response.text();
      } catch (err) {
        lastError = err;
        // Some networks reset direct TLS to the feed hosts but reach them
        // through an HTTP proxy. Fall back to the proxy once before giving up.
        if (attempt === 1 && !proxyAgent) {
          proxyAgent = new ProxyAgent(proxyUrl);
          continue;
        }
        if (attempt < 3) {
          await new Promise((resolve) => setTimeout(resolve, 500 * attempt));
        }
      }
    }
    throw lastError;
  } finally {
    if (dispatcher) await dispatcher.close();
    if (proxyAgent) await proxyAgent.close().catch(() => {});
  }
}

/**
 * Pulls every configured free subscription and parses it. Each source
 * contributes at most `perSourceLimit` nodes, duplicates across feeds are
 * dropped by fingerprint, and the result is interleaved across sources so one
 * huge feed cannot crowd out the others.
 *
 * The list is deliberately larger than the pool target: free feeds rot
 * quickly, so the pool is filled after a health screen instead of being
 * padded with dead entries from the head of each file.
 */
export async function collectFreePoolCandidates(config, { fetchImpl = fetchText } = {}) {
  if (!config?.enabled) return { candidates: [], perSource: {}, errors: [] };
  const candidates = [];
  const seen = new Set();
  const perSource = {};
  const errors = [];

  for (const source of config.sources) {
    let payload = '';
    try {
      payload = await fetchImpl(source.url, source.skipCertVerify);
    } catch (err) {
      errors.push({ source: source.id, error: err.message });
      continue;
    }
    const parsed = Parser.parse(payload);
    let kept = 0;
    let skipped = 0;
    for (const rawNode of parsed) {
      if (kept >= config.perSourceLimit) break;
      const { valid, meta } = normalizeFreeNode(rawNode, source.prefix, source.id);
      if (!valid) {
        skipped += 1;
        continue;
      }
      if (seen.has(meta.fingerprint)) {
        skipped += 1;
        continue;
      }
      seen.add(meta.fingerprint);
      candidates.push(meta);
      kept += 1;
    }
    perSource[source.id] = { kept, skipped, parsed: parsed.length };
  }

  return { candidates, perSource, errors };
}

function waitForPort(port, timeoutMs) {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    const attempt = () => {
      const socket = net.connect({ port, host: '127.0.0.1' });
      socket.once('connect', () => {
        socket.destroy();
        resolve(true);
      });
      socket.once('error', () => {
        socket.destroy();
        if (Date.now() - startedAt > timeoutMs) {
          resolve(false);
          return;
        }
        setTimeout(attempt, 200);
      });
    };
    attempt();
  });
}

async function switchMihomoGroup(controllerUrl, groupName, proxyName) {
  const response = await fetch(`${controllerUrl}/proxies/${encodeURIComponent(groupName)}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: proxyName }),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) {
    throw new Error(`mihomo switch failed: ${response.status}`);
  }
  await new Promise((resolve) => setTimeout(resolve, 120));
}

/**
 * Cheap pre-screen through the Mihomo REST delay endpoint. It tests a single
 * proxy directly, so many nodes can be screened concurrently without racing
 * on a shared select group.
 */
async function mihomoDelay(controllerUrl, proxyName, url, timeoutMs) {
  const endpoint = `${controllerUrl}/proxies/${encodeURIComponent(proxyName)}/delay`
    + `?timeout=${timeoutMs}&url=${encodeURIComponent(url)}`;
  const response = await fetch(endpoint, { signal: AbortSignal.timeout(timeoutMs + 5000) });
  if (!response.ok) return null;
  const body = await response.json().catch(() => null);
  const delay = Number(body?.delay);
  return Number.isFinite(delay) && delay >= 0 ? delay : null;
}

async function probeOneNode(config, agent) {
  const startedAt = Date.now();
  let egressIp = null;

  // All targets are probed concurrently: a dead node must not cost three
  // sequential timeouts when the pool holds hundreds of candidates.
  const targetChecks = await Promise.all(config.probeTargets.map(async (target) => {
    try {
      const response = await fetch(target.url, {
        dispatcher: agent,
        headers: {
          accept: 'application/json,text/plain',
          'user-agent': 'gns-free-pool-probe/1.0',
        },
        redirect: 'follow',
        signal: AbortSignal.timeout(config.probeTimeoutMs),
      });
      const body = await response.text();
      const observedIp = target.kind === 'ip' ? extractEgressIp(body) : null;
      if (observedIp && !egressIp) egressIp = observedIp;
      const passed = response.ok && (
        target.kind === 'ip' ? Boolean(observedIp)
          : target.kind === 'body' ? body.includes(target.expectedText)
            : response.status === target.expectedStatus
      );
      return { url: target.url, kind: target.kind, ok: passed, status: response.status };
    } catch (error) {
      return { url: target.url, kind: target.kind, ok: false, error: error?.name || 'error' };
    }
  }));
  const passedTargets = targetChecks.filter((target) => target.ok).length;
  const latencyMs = Date.now() - startedAt;
  if (!egressIp) {
    return { ok: false, latency_ms: latencyMs, target_checks: targetChecks, error: 'egress_ip_unavailable' };
  }
  if (passedTargets < config.connectivityMinTargets) {
    return {
      ok: false,
      egress_ip: egressIp,
      latency_ms: latencyMs,
      target_checks: targetChecks,
      error: 'connectivity_below_threshold',
    };
  }
  return {
    ok: true,
    egress_ip: egressIp,
    latency_ms: latencyMs,
    target_checks: targetChecks,
    connectivity_score: Math.round((passedTargets / targetChecks.length) * 100),
  };
}

function shardCandidates(candidates, shards) {
  const buckets = Array.from({ length: shards }, () => []);
  candidates.forEach((candidate, index) => buckets[index % shards].push(candidate));
  return buckets.filter((bucket) => bucket.length > 0);
}

/**
 * Screens candidates with the Mihomo REST delay endpoint. Every worker owns
 * its own Mihomo process, its own select group and its own proxy port, so the
 * health screen never races on a shared group.
 */
export async function screenFreePool(config, candidates, {
  mihomoBin,
  mixedBasePort = 37910,
  controllerBasePort = 39110,
  concurrency = config?.concurrency || FREE_POOL_DEFAULTS.concurrency,
  log = () => {},
} = {}) {
  if (!config?.enabled || candidates.length === 0) return [];
  if (!mihomoBin) throw new Error('probeFreePool requires a mihomo binary');

  // The screen is bounded in both size and wall time. Free feeds are mostly
  // dead, so screening everything would burn the whole CI budget to find a
  // handful of live nodes.
  const budget = Math.min(candidates.length, config.screenLimit || FREE_POOL_DEFAULTS.screenLimit);
  const deadline = Date.now() + (config.screenDeadlineMs || FREE_POOL_DEFAULTS.screenDeadlineMs);
  const queue = candidates.slice(0, budget);
  const shards = shardCandidates(queue, Math.max(1, concurrency));
  const results = new Map();

  await Promise.all(shards.map(async (shard, shardIndex) => {
    const mixedPort = mixedBasePort + shardIndex;
    const controllerPort = controllerBasePort + shardIndex;
    const controllerUrl = `http://127.0.0.1:${controllerPort}`;
    const groupName = 'FREE_POOL';
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `gns-free-w${shardIndex}-`));
    const proxies = shard.map((meta, index) => {
      const node = structuredClone(meta.proxyDict);
      node.name = `free-${shardIndex}-${index}`;
      return node;
    });
    const configYaml = {
      'mixed-port': mixedPort,
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'silent',
      ipv6: false,
      'external-controller': `127.0.0.1:${controllerPort}`,
      proxies,
      'proxy-groups': [{ name: groupName, type: 'select', proxies: proxies.map((p) => p.name) }],
      rules: [`MATCH,${groupName}`],
    };
    fs.writeFileSync(path.join(workDir, 'config.yaml'), yaml.dump(configYaml, { lineWidth: -1 }), 'utf8');

    let proc = null;
    let agent = null;
    try {
      proc = spawn(mihomoBin, ['-d', workDir], { stdio: 'ignore' });
      // A shard holds hundreds of proxy definitions, so mihomo needs more than
      // the default window to parse them and open the controller port.
      const ready = await waitForPort(controllerPort, 60000);
      if (!ready) throw new Error(`mihomo startup timeout on port ${controllerPort}`);
      agent = new ProxyAgent(`http://127.0.0.1:${mixedPort}`);

      // Phase 1: concurrent delay pre-screen through the REST API.
      const delays = new Map();
      let delayCursor = 0;
      async function delayWorker() {
        while (delayCursor < proxies.length) {
          const index = delayCursor;
          delayCursor += 1;
          const delay = await mihomoDelay(
            controllerUrl,
            proxies[index].name,
            DELAY_TEST_URL,
            config.delayTimeoutMs
          ).catch(() => null);
          delays.set(proxies[index].name, delay);
          if (Date.now() > deadline) return;
        }
      }
      // The REST delay endpoint drives its own request per node, so the
      // screen can run much wider than the number of Mihomo workers.
      const delayWorkers = Math.max(1, Math.min(24, proxies.length));
      await Promise.all(Array.from({ length: delayWorkers }, () => delayWorker()));

      for (const [index, proxy] of proxies.entries()) {
        const meta = shard[index];
        const delay = delays.get(proxy.name);
        results.set(meta.fingerprint, {
          meta,
          delay_ms: delay ?? null,
          alive: delay !== null && delay !== undefined,
        });
      }
      // Candidates that were never reached because the screen hit its
      // deadline are recorded as unscreened, not as dead.
      for (const meta of shard) {
        if (!results.has(meta.fingerprint)) {
          results.set(meta.fingerprint, { meta, delay_ms: null, alive: false, unscreened: true });
        }
      }
    } catch (err) {
      log(`[free-pool] worker ${shardIndex} failed: ${err.message}`);
      for (const meta of shard) {
        if (!results.has(meta.fingerprint)) {
          results.set(meta.fingerprint, {
            meta,
            delay_ms: null,
            alive: false,
            error: 'worker_failed',
            detail: err.message,
          });
        }
      }
    } finally {
      if (agent) await agent.close().catch(() => {});
      if (proc && !proc.killed) {
        proc.kill('SIGTERM');
        await new Promise((r) => setTimeout(r, 200));
        if (proc.exitCode === null) proc.kill('SIGKILL');
      }
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }));

  return [...results.values()];
}

/**
 * Fills the pool from screened candidates. Survivors are interleaved across
 * sources and ordered by measured delay, so the pool holds the fastest live
 * nodes of every feed instead of the first entries of each file.
 */
export function fillFreePool(screened, config) {
  const bySource = new Map();
  for (const entry of screened) {
    if (!entry?.alive) continue;
    const sourceId = entry.meta.sourceId;
    if (!bySource.has(sourceId)) bySource.set(sourceId, []);
    bySource.get(sourceId).push(entry);
  }
  for (const list of bySource.values()) {
    list.sort((a, b) => (a.delay_ms ?? Number.MAX_SAFE_INTEGER) - (b.delay_ms ?? Number.MAX_SAFE_INTEGER));
  }
  const ordered = [];
  let progressed = true;
  while (ordered.length < config.effectivePoolSize && progressed) {
    progressed = false;
    for (const source of config.sources) {
      const list = bySource.get(source.id);
      if (!list || list.length === 0) continue;
      ordered.push(list.shift());
      progressed = true;
      if (ordered.length >= config.effectivePoolSize) break;
    }
  }
  return ordered;
}

/**
 * Runs the detailed multi-target probe on the filled pool. Every candidate is
 * switched individually on a per-worker select group, so the observed egress
 * IP always belongs to the node under test.
 */
export async function probeFreePool(config, poolEntries, {
  mihomoBin,
  mixedBasePort = 37910,
  controllerBasePort = 39110,
  concurrency = config?.concurrency || FREE_POOL_DEFAULTS.concurrency,
  attempts = config?.attempts || FREE_POOL_DEFAULTS.attempts,
  intel = null,
  log = () => {},
  createProbeAgent = null,
  probeNode = null,
  startMihomo = null,
  selectProxy = null,
} = {}) {
  if (!config?.enabled || poolEntries.length === 0) return [];
  if (!mihomoBin) throw new Error('probeFreePool requires a mihomo binary');

  const shards = shardCandidates(poolEntries, Math.max(1, concurrency));
  const results = new Array(poolEntries.length);
  const indexByFingerprint = new Map();
  poolEntries.forEach((entry, index) => indexByFingerprint.set(entry.meta.fingerprint, index));

  await Promise.all(shards.map(async (shard, shardIndex) => {
    const mixedPort = mixedBasePort + shardIndex;
    const controllerPort = controllerBasePort + shardIndex;
    const controllerUrl = `http://127.0.0.1:${controllerPort}`;
    const groupName = 'FREE_POOL';
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `gns-free-p${shardIndex}-`));
    const proxies = shard.map((entry, index) => {
      const node = structuredClone(entry.meta.proxyDict);
      node.name = `free-${shardIndex}-${index}`;
      return node;
    });
    const configYaml = {
      'mixed-port': mixedPort,
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'silent',
      ipv6: false,
      'external-controller': `127.0.0.1:${controllerPort}`,
      proxies,
      'proxy-groups': [{ name: groupName, type: 'select', proxies: proxies.map((p) => p.name) }],
      rules: [`MATCH,${groupName}`],
    };
    fs.writeFileSync(path.join(workDir, 'config.yaml'), yaml.dump(configYaml, { lineWidth: -1 }), 'utf8');

    let proc = null;
    let agent = null;
    try {
      if (startMihomo) {
        proc = await startMihomo({ mihomoBin, workDir, controllerPort, mixedPort, groupName, proxies });
      } else {
        proc = spawn(mihomoBin, ['-d', workDir], { stdio: 'ignore' });
        // A shard holds hundreds of proxy definitions, so mihomo needs more
        // than the default window to parse them and open the controller port.
        const ready = await waitForPort(controllerPort, 60000);
        if (!ready) throw new Error(`mihomo startup timeout on port ${controllerPort}`);
      }

      for (const [index, proxy] of proxies.entries()) {
        const entry = shard[index];
        const position = indexByFingerprint.get(entry.meta.fingerprint);
        let probe = null;
        for (let attempt = 1; attempt <= attempts; attempt += 1) {
          // The proxy agent must be rebuilt for every node. Undici keeps
          // pooled connections alive, and a pooled connection still carries
          // the tunnel of the node that opened it. Reusing one agent across
          // nodes made the probe report the previous node's egress IP, so a
          // pool of hundreds of nodes collapsed onto a handful of exits.
          if (agent) await agent.close().catch(() => {});
          agent = createProbeAgent
            ? createProbeAgent(mixedPort)
            : new ProxyAgent(`http://127.0.0.1:${mixedPort}`);
          try {
            if (selectProxy) {
              await selectProxy({ controllerUrl, groupName, proxyName: proxy.name });
            } else {
              await switchMihomoGroup(controllerUrl, groupName, proxy.name);
            }
          } catch (err) {
            probe = { ok: false, error: 'switch_failed', detail: err.message, latency_ms: 0 };
            break;
          }
          probe = probeNode
            ? await probeNode(config, agent)
            : await probeOneNode(config, agent);
          if (probe.ok) break;
          if (attempt < attempts) {
            await new Promise((resolve) => setTimeout(resolve, 400 * attempt));
          }
        }
        results[position] = { ...probe, delay_ms: entry.delay_ms ?? null, meta: entry.meta };
      }
    } catch (err) {
      log(`[free-pool] probe worker ${shardIndex} failed: ${err.message}`);
      for (const entry of shard) {
        const position = indexByFingerprint.get(entry.meta.fingerprint);
        if (!results[position]) {
          results[position] = {
            ok: false,
            error: 'worker_failed',
            detail: err.message,
            latency_ms: 0,
            delay_ms: entry.delay_ms ?? null,
            meta: entry.meta,
          };
        }
      }
    } finally {
      if (agent) await agent.close().catch(() => {});
      if (proc && !proc.killed) {
        proc.kill('SIGTERM');
        await new Promise((r) => setTimeout(r, 200));
        if (proc.exitCode === null) proc.kill('SIGKILL');
      }
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }));

  const passed = results.filter((item) => item?.ok && item.egress_ip);
  const egressCounts = new Map();
  for (const item of passed) egressCounts.set(item.egress_ip, (egressCounts.get(item.egress_ip) || 0) + 1);

  const rows = new Map();
  if (intel) {
    const uniqueIps = [...new Set(passed.map((item) => item.egress_ip))];
    // Each lookup performs a PTR query with a 2.5s timeout, so they must run
    // concurrently or a 200-node pool would spend minutes waiting on DNS.
    const batchSize = 16;
    for (let start = 0; start < uniqueIps.length; start += batchSize) {
      const batch = uniqueIps.slice(start, start + batchSize);
      const resolved = await Promise.all(batch.map((ip) => intel.lookup(ip).catch(() => null)));
      resolved.forEach((row, index) => {
        if (row) rows.set(batch[index], row);
      });
    }
  }

  return results.map((item) => {
    if (!item?.ok) return item;
    const row = rows.get(item.egress_ip);
    if (!row) return { ...item, purity: null };
    const sharedExitCount = egressCounts.get(item.egress_ip) || 1;
    const { score: baseScore, reasons: baseReasons } = scorePurity(row);
    const reasons = [...baseReasons];
    const sharedPenalty = sharedEgressPenalty(sharedExitCount);
    const score = Math.max(0, baseScore - sharedPenalty);
    if (sharedExitCount > 1) reasons.push(`shared_egress:${sharedExitCount}`);
    return {
      ...item,
      purity: {
        score,
        reasons,
        isp: row.isp || row.org || null,
        country_code: row.country_code || '',
        hosting: Boolean(row.hosting),
        proxy: Boolean(row.proxy),
        mobile: Boolean(row.mobile),
        residential_proxy: Boolean(row.residentialProxy),
        vpn: Boolean(row.vpn),
        tor: Boolean(row.tor),
        cdn: Boolean(row.cdn),
        reverse: row.reverse || '',
        asn: row.asn || null,
        as: row.as || '',
        sources: row.sources || {},
        shared_egress_count: sharedExitCount,
        datacenter_marker: row.datacenterMarker || '',
      },
    };
  });
}

export async function enrichFreePoolProbes(probes, intel) {
  const passing = (probes || []).filter((item) => item?.ok && item.egress_ip);
  const egressCounts = new Map();
  for (const item of passing) egressCounts.set(item.egress_ip, (egressCounts.get(item.egress_ip) || 0) + 1);
  const rows = new Map();
  if (intel) {
    const uniqueIps = [...new Set(passing.map((item) => item.egress_ip))];
    for (let start = 0; start < uniqueIps.length; start += 16) {
      const batch = uniqueIps.slice(start, start + 16);
      const resolved = await Promise.all(batch.map((ip) => intel.lookup(ip).catch(() => null)));
      resolved.forEach((row, index) => { if (row) rows.set(batch[index], row); });
    }
  }
  return (probes || []).map((item) => {
    const row = rows.get(item?.egress_ip);
    if (!row || !item?.ok) return { ...item, purity: null };
    const sharedExitCount = egressCounts.get(item.egress_ip) || 1;
    const { score: baseScore, reasons } = scorePurity(row);
    if (sharedExitCount > 1) reasons.push(`shared_egress:${sharedExitCount}`);
    return {
      ...item,
      purity: {
        score: Math.max(0, baseScore - sharedEgressPenalty(sharedExitCount)), reasons,
        isp: row.isp || row.org || null, country_code: row.country_code || '',
        hosting: Boolean(row.hosting), proxy: Boolean(row.proxy), mobile: Boolean(row.mobile),
        residential_proxy: Boolean(row.residentialProxy), vpn: Boolean(row.vpn),
        tor: Boolean(row.tor), cdn: Boolean(row.cdn), reverse: row.reverse || '',
        asn: row.asn || null, as: row.as || '', sources: row.sources || {},
        shared_egress_count: sharedExitCount, datacenter_marker: row.datacenterMarker || '',
      },
    };
  });
}

/**
 * Ranks the probed pool and keeps the best `publishSize` nodes. Datacenter,
 * proxy, VPN, Tor and CDN evidence lowers the purity score; the configured
 * hard-block reasons are removed outright. Ties are broken by connectivity and
 * then by latency, and only one node per egress IP is published.
 */
export function selectFreePoolPublishable(probes, publishSize, config = {}) {
  const exclude = new Set(config.excludeReasons || DEFAULT_EXCLUDE_REASONS);
  const maxPerEgress = Math.max(1, Number(config.maxPerEgress) || 1);
  const requireCnReachable = config.cnRequireReachable !== false;
  const requireCnFullProbe = config.cnFullProbeRequired === true;
  const passing = (probes || []).filter((probe) => probe?.ok && probe.egress_ip);
  if (requireCnFullProbe) {
    return selectFreePoolPublishable(probes.filter((probe) => (
      probe?.ok
      && probe.egress_ip
      && probe.cn_full_probe?.checked === true
      && probe.cn_full_probe?.ok === true
      && probe.cn_full_probe?.https === true
      && probe.cn_full_probe?.stable_passes === 2
      && probe.cn_full_probe?.egress_ip
    )), publishSize, {
      ...config,
      cnFullProbeRequired: false,
      // Real device egress and HTTPS evidence supersede CDN/anycast labels;
      // retain their purity penalty while keeping Tor and paid proxy blocks.
      excludeReasons: (config.excludeReasons || DEFAULT_EXCLUDE_REASONS).filter((reason) => reason !== 'cdn_or_anycast'),
    });
  }
  // Only enforce CN reachability filtering when at least one candidate actually
  // received a mainland China probe verdict. If the external probing API is
  // completely unreachable during a CI run, degrade to overseas results instead
  // of wiping the entire free subscription.
  const hasCnSignal = passing.some((probe) => probe.cn_probe?.checked === true);
  const ranked = passing
    .filter((probe) => {
      const reasons = probe.purity?.reasons || [];
      // Only the configured hard blocks remove a node outright. A datacenter
      // ASN or a PTR marker already lowers the purity score, which is what
      // decides the ranking. Treating them as rejections here contradicts the
      // scoring rules and starves the published set: free feeds are hosted in
      // datacenters by nature, so almost every candidate carries such a
      // marker and the pool collapsed to a fraction of the publish target.
      if (reasons.some((reason) => exclude.has(reason))) return false;
      if (hasCnSignal) {
        if (probe.cn_probe?.checked === true && probe.cn_probe?.reachable === false) return false;
        if (requireCnReachable && probe.cn_probe?.reachable !== true) return false;
      }
      return true;
    })
    .sort((a, b) => {
      const aCnRank = a.cn_probe?.reachable === true ? 1 : 0;
      const bCnRank = b.cn_probe?.reachable === true ? 1 : 0;
      if (aCnRank !== bCnRank) return bCnRank - aCnRank;
      const aScore = a.purity?.score ?? -1;
      const bScore = b.purity?.score ?? -1;
      if (aScore !== bScore) return bScore - aScore;
      const aConn = a.connectivity_score ?? 0;
      const bConn = b.connectivity_score ?? 0;
      if (aConn !== bConn) return bConn - aConn;
      const aCnLat = a.cn_probe?.avg_latency_ms;
      const bCnLat = b.cn_probe?.avg_latency_ms;
      if (Number.isFinite(aCnLat) && Number.isFinite(bCnLat) && aCnLat !== bCnLat) {
        return aCnLat - bCnLat;
      }
      return (a.latency_ms || 0) - (b.latency_ms || 0);
    });
  const egressCounts = new Map();
  const selected = [];
  const limit = Math.min(publishSize, config.effectivePublishSize || publishSize);

  // First pass: one node per egress IP, so the published set covers as many
  // distinct exits as the pool can offer.
  for (const probe of ranked) {
    if (egressCounts.has(probe.egress_ip)) continue;
    egressCounts.set(probe.egress_ip, 1);
    selected.push(probe);
    if (selected.length >= limit) break;
  }

  // Second pass: fill the remaining slots with additional nodes behind an
  // already published egress, up to the per-egress cap.
  if (selected.length < limit) {
    for (const probe of ranked) {
      if (selected.includes(probe)) continue;
      const used = egressCounts.get(probe.egress_ip) || 0;
      if (used >= maxPerEgress) continue;
      egressCounts.set(probe.egress_ip, used + 1);
      selected.push(probe);
      if (selected.length >= limit) break;
    }
  }
  return selected;
}

/**
 * Builds a standalone Clash config for the published free-node pool. It is
 * intentionally independent from the residential subscription: different
 * groups, different rules and its own node set.
 */
export function buildFreePoolConfig(selected, {
  relayGroup = '免费节点-中转',
  standardExits = [],
} = {}) {
  if (!Array.isArray(selected) || selected.length === 0) {
    throw new Error('Free node pool has no publishable node');
  }
  const proxies = [];
  const countryGroups = new Map();
  const seenNames = new Set();

  for (const [index, probe] of selected.entries()) {
    const meta = probe.meta;
    if (!meta?.proxyDict) continue;
    const node = structuredClone(meta.proxyDict);
    const cc = String(probe.purity?.country_code || '').trim().toUpperCase() || 'XX';
    const egress = String(probe.egress_ip || '');
    const lastOctet = egress.includes('.') ? egress.split('.').pop() : egress.split(':').pop();
    let name = sanitizeName(`免费-${countryLabel(cc)}-${egress}-${String(index + 1).padStart(3, '0')}-${lastOctet}`);
    while (seenNames.has(name)) name = `${name}-x`.slice(0, 62);
    seenNames.add(name);
    node.name = name;
    node.udp = true;
    proxies.push(node);
    if (!countryGroups.has(cc)) countryGroups.set(cc, []);
    countryGroups.get(cc).push(name);
  }

  if (proxies.length === 0) throw new Error('Free node pool produced no proxy entries');
  const allNames = proxies.map((p) => p.name);

  // Only standard-tier residential exits may ever be attached to the free
  // subscription. Premium exits are strictly reserved for the private main
  // subscription and are filtered out defensively even if passed in.
  const eligibleStandard = (Array.isArray(standardExits) ? standardExits : []).filter((exit) => {
    if (!exit || typeof exit !== 'object') return false;
    if (String(exit.tier || '').trim().toLowerCase() !== 'standard') return false;
    const port = Number(exit.port);
    return Boolean(exit.id && exit.host && Number.isInteger(port) && port >= 1 && port <= 65535);
  });

  const homeByRegion = new Map();
  for (const exit of eligibleStandard) {
    const name = sanitizeName(`家宽-${exit.id}`);
    if (seenNames.has(name)) continue;
    seenNames.add(name);
    const scheme = String(exit.scheme || 'http').trim().toLowerCase();
    const proxy = {
      name,
      type: 'http',
      server: String(exit.host).trim(),
      port: Number(exit.port),
      ...(exit.username ? { username: String(exit.username), password: String(exit.secret || exit.password || '') } : {}),
      ...(scheme === 'https' ? { tls: true, 'skip-cert-verify': true } : {}),
      'dialer-proxy': relayGroup,
      udp: false,
    };
    proxies.push(proxy);
    const cc = String(exit.region || 'XX').trim().toUpperCase();
    if (!homeByRegion.has(cc)) homeByRegion.set(cc, []);
    homeByRegion.get(cc).push(name);
  }

  const homeRegionGroups = [];
  for (const [cc, members] of homeByRegion.entries()) {
    homeRegionGroups.push({
      name: sanitizeName(`家宽-${countryLabel(cc)}标准-自动`),
      type: 'url-test',
      lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      tolerance: 50,
      proxies: members,
    });
  }

  let standardTopName = null;
  const homeExtraGroups = [];
  if (homeRegionGroups.length > 1) {
    standardTopName = '家宽-标准-自动';
    homeExtraGroups.push({
      name: standardTopName,
      type: 'url-test',
      lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      tolerance: 50,
      proxies: homeRegionGroups.map((g) => g.name),
    });
    homeExtraGroups.push(...homeRegionGroups);
  } else if (homeRegionGroups.length === 1) {
    standardTopName = homeRegionGroups[0].name;
    homeExtraGroups.push(homeRegionGroups[0]);
  }

  const selectorProxies = [
    ...(standardTopName ? [standardTopName] : []),
    '免费节点-自动选择',
    '免费节点-故障转移',
    ...(homeRegionGroups.length > 1 ? homeRegionGroups.map((g) => g.name) : []),
    ...allNames,
  ];

  const proxyGroups = [
    {
      name: '免费节点选择',
      type: 'select',
      proxies: selectorProxies,
    },
    {
      name: '免费节点-自动选择',
      type: 'url-test', lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      tolerance: 50,
      proxies: [...allNames],
    },
    {
      name: '免费节点-故障转移',
      type: 'fallback', lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      proxies: [...allNames],
    },
    {
      name: relayGroup,
      type: 'url-test', lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      tolerance: 50,
      proxies: [...allNames],
    },
    ...homeExtraGroups,
    {
      name: '国内直连',
      type: 'select',
      proxies: ['DIRECT'],
    },
  ];

  for (const [cc, list] of countryGroups.entries()) {
    proxyGroups.push({
      name: sanitizeName(`免费节点-${countryLabel(cc)}`),
      type: 'url-test', lazy: false,
      url: DELAY_TEST_URL,
      interval: 300,
      tolerance: 50,
      proxies: list,
    });
  }

  const rules = [
    'AND,((NETWORK,udp),(DST-PORT,443)),REJECT',
    'IP-CIDR,127.0.0.0/8,国内直连',
    'IP-CIDR,172.16.0.0/12,国内直连',
    'IP-CIDR,192.168.0.0/16,国内直连',
    'IP-CIDR,10.0.0.0/8,国内直连',
    'GEOIP,LAN,国内直连,no-resolve',
    'MATCH,免费节点选择',
  ];

  return {
    'mixed-port': 7890,
    'allow-lan': false,
    mode: 'rule',
    'log-level': 'warning',
    ipv6: false,
    dns: {
      enable: true,
      'enhanced-mode': 'fake-ip',
      'fake-ip-range': '198.18.0.1/16',
      nameserver: ['1.1.1.1', '8.8.8.8'],
    },
    proxies,
    'proxy-groups': proxyGroups,
    rules,
  };
}

export function summarizeFreePool(config, candidates, probes, selected) {
  const passed = (probes || []).filter((probe) => probe?.ok && probe.egress_ip);
  const regions = new Set();
  for (const probe of selected || []) {
    const cc = String(probe.purity?.country_code || '').trim().toUpperCase();
    if (cc) regions.add(cc);
  }
  return {
    enabled: Boolean(config?.enabled),
    sources: (config?.sources || []).map((source) => source.id),
    pool_size: (candidates || []).length,
    pool_target: config?.poolSize ?? 0,
    probed: (probes || []).length,
    passed: passed.length,
    published: (selected || []).length,
    publish_target: config?.publishSize ?? 0,
    regions: [...regions].sort(),
    region_count: regions.size,
    top: (selected || []).slice(0, 20).map((probe) => ({
      name: probe.meta?.sourceName || '',
      egress_ip: probe.egress_ip,
      country_code: probe.purity?.country_code || '',
      purity_score: probe.purity?.score ?? null,
      purity_reasons: probe.purity?.reasons || [],
      latency_ms: probe.latency_ms ?? null,
      delay_ms: probe.delay_ms ?? null,
      cn_reachable: probe.cn_probe?.reachable ?? null,
      cn_latency_ms: probe.cn_probe?.avg_latency_ms ?? null,
    })),
  };
}
