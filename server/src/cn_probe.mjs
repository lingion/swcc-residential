import { fetch } from 'undici';

const GLOBALPING_API_BASE = 'https://api.globalping.io/v1';
const DEFAULT_CN_PROBES = 2;
const DEFAULT_PACKETS = 3;
const DEFAULT_CONCURRENCY = 4;
const DEFAULT_MAX_ENDPOINTS = 110;
const DEFAULT_POLL_INTERVAL_MS = 1500;
const DEFAULT_POLL_TIMEOUT_MS = 20000;

// Protocols that carry traffic exclusively over UDP. A TCP SYN probe to their
// server port always fails even when the server is completely reachable from
// mainland China, so these fall back to ICMP reachability to catch IP bans.
const UDP_ONLY_TYPES = new Set([
  'hysteria',
  'hysteria2',
  'hy2',
  'tuic',
  'wireguard',
  'wg',
]);

export function cnProbeProtocolForProxy(proxyType) {
  const type = String(proxyType || '').trim().toLowerCase();
  return UDP_ONLY_TYPES.has(type) ? 'ICMP' : 'TCP';
}

export function cnEndpointKey(proxy) {
  const server = String(proxy?.server || '').trim().toLowerCase();
  const port = Number(proxy?.port);
  if (!server) return null;
  const protocol = cnProbeProtocolForProxy(proxy?.type);
  if (protocol === 'ICMP') return `icmp:${server}`;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return `tcp:${server}:${port}`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseMeasurementResults(data) {
  const items = Array.isArray(data?.results) ? data.results : [];
  let passed = 0;
  const latencies = [];
  const cities = [];
  for (const item of items) {
    const city = item?.probe?.city || '';
    if (city) cities.push(city);
    const result = item?.result || {};
    const rcv = Number(result?.stats?.rcv || 0);
    if (result.status === 'finished' && rcv > 0) {
      passed += 1;
      const avg = Number(result?.stats?.avg);
      if (Number.isFinite(avg) && avg >= 0) latencies.push(avg);
    }
  }
  const avgLatencyMs = latencies.length > 0
    ? Math.round(latencies.reduce((sum, v) => sum + v, 0) / latencies.length)
    : null;
  return {
    probesTotal: items.length,
    probesPassed: passed,
    reachable: items.length > 0 ? passed > 0 : null,
    avgLatencyMs,
    cities,
  };
}

/**
 * Probes a single endpoint (host + port) from mainland China via Globalping.
 * Returns structured status including rate-limit metadata so callers can stop
 * cleanly before hitting API throttling.
 */
export async function probeEndpointFromChina({
  server,
  port,
  protocol = 'TCP',
  probeCount = DEFAULT_CN_PROBES,
  packets = DEFAULT_PACKETS,
  apiToken = '',
  apiBase = GLOBALPING_API_BASE,
  fetchImpl = fetch,
  pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  pollTimeoutMs = DEFAULT_POLL_TIMEOUT_MS,
} = {}) {
  const headers = {
    'content-type': 'application/json',
    'user-agent': 'gns-cn-reachability-probe/1.0',
  };
  if (apiToken) headers.authorization = `Bearer ${apiToken}`;

  const measurementOptions = protocol === 'ICMP'
    ? { protocol: 'ICMP', packets }
    : { protocol: 'TCP', port: Number(port), packets };

  const body = {
    type: 'ping',
    target: server,
    locations: [{ country: 'CN', limit: probeCount }],
    measurementOptions,
  };

  let createRes;
  try {
    createRes = await fetchImpl(`${apiBase}/measurements`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    return {
      checked: false,
      reachable: null,
      protocol,
      error: err?.name === 'TimeoutError' ? 'api_timeout' : 'api_network_error',
    };
  }

  const remainingHeader = createRes.headers?.get?.('x-ratelimit-remaining');
  const rateLimitRemaining = remainingHeader !== null && remainingHeader !== undefined && remainingHeader !== ''
    ? Number(remainingHeader)
    : null;

  if (createRes.status === 429) {
    return {
      checked: false,
      reachable: null,
      protocol,
      rateLimited: true,
      rateLimitRemaining: 0,
      error: 'rate_limited',
    };
  }

  if (!createRes.ok) {
    return {
      checked: false,
      reachable: null,
      protocol,
      rateLimitRemaining,
      error: `api_http_${createRes.status}`,
    };
  }

  const created = await createRes.json().catch(() => null);
  const id = created?.id;
  if (!id) {
    return {
      checked: false,
      reachable: null,
      protocol,
      rateLimitRemaining,
      error: 'missing_measurement_id',
    };
  }

  const deadline = Date.now() + pollTimeoutMs;
  while (Date.now() < deadline) {
    await sleep(pollIntervalMs);
    let pollRes;
    try {
      pollRes = await fetchImpl(`${apiBase}/measurements/${encodeURIComponent(id)}`, {
        headers: { 'user-agent': 'gns-cn-reachability-probe/1.0' },
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      continue;
    }
    if (!pollRes.ok) continue;
    const data = await pollRes.json().catch(() => null);
    if (!data || data.status !== 'finished') continue;

    const parsed = parseMeasurementResults(data);
    return {
      checked: parsed.probesTotal > 0,
      reachable: parsed.reachable,
      protocol,
      probes_passed: parsed.probesPassed,
      probes_total: parsed.probesTotal,
      avg_latency_ms: parsed.avgLatencyMs,
      cities: parsed.cities,
      rateLimitRemaining,
    };
  }

  return {
    checked: false,
    reachable: null,
    protocol,
    rateLimitRemaining,
    error: 'poll_timeout',
  };
}

/**
 * Probes the unique proxy endpoints of overseas-passing free nodes from
 * mainland China, attaching a `cn_probe` field to every probe entry.
 *
 * Endpoints are deduplicated by (protocol, server, port) and ordered by the
 * upstream priority (purity score desc, connectivity desc, latency asc) so the
 * strongest candidates always get checked first within the API credit budget.
 */
export async function probeFreePoolChinaReachability(probes, {
  enabled = true,
  probeCount = DEFAULT_CN_PROBES,
  packets = DEFAULT_PACKETS,
  concurrency = DEFAULT_CONCURRENCY,
  maxEndpoints = DEFAULT_MAX_ENDPOINTS,
  apiToken = process.env.GLOBALPING_API_TOKEN || '',
  fetchImpl = fetch,
  pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
  pollTimeoutMs = DEFAULT_POLL_TIMEOUT_MS,
  log = () => {},
} = {}) {
  const input = Array.isArray(probes) ? probes : [];
  if (!enabled || input.length === 0) {
    return {
      probes: input,
      summary: {
        enabled: Boolean(enabled),
        unique_endpoints: 0,
        checked_endpoints: 0,
        reachable_endpoints: 0,
        blocked_endpoints: 0,
        skipped_budget: 0,
        rate_limited: false,
      },
    };
  }

  // Order passing candidates by purity -> connectivity -> latency so the best
  // endpoints consume the Globalping budget first.
  const prioritized = input
    .filter((item) => item?.ok && item.egress_ip && item.meta?.proxyDict)
    .slice()
    .sort((a, b) => {
      const aScore = a.purity?.score ?? -1;
      const bScore = b.purity?.score ?? -1;
      if (aScore !== bScore) return bScore - aScore;
      const aConn = a.connectivity_score ?? 0;
      const bConn = b.connectivity_score ?? 0;
      if (aConn !== bConn) return bConn - aConn;
      return (a.latency_ms || 0) - (b.latency_ms || 0);
    });

  const uniqueEndpoints = [];
  const seenKeys = new Set();
  for (const item of prioritized) {
    const proxy = item.meta.proxyDict;
    const key = cnEndpointKey(proxy);
    if (!key || seenKeys.has(key)) continue;
    seenKeys.add(key);
    uniqueEndpoints.push({
      key,
      server: String(proxy.server).trim(),
      port: Number(proxy.port),
      protocol: cnProbeProtocolForProxy(proxy.type),
    });
  }

  const budget = Math.max(1, Number(maxEndpoints) || DEFAULT_MAX_ENDPOINTS);
  const toCheck = uniqueEndpoints.slice(0, budget);
  const skippedBudget = Math.max(0, uniqueEndpoints.length - toCheck.length);

  log(`[free-pool] China reachability check: ${toCheck.length}/${uniqueEndpoints.length} unique endpoints (probes=${probeCount}, concurrency=${concurrency})`);

  const resultsByKey = new Map();
  let cursor = 0;
  let rateLimited = false;

  async function worker() {
    while (cursor < toCheck.length) {
      if (rateLimited) return;
      const endpoint = toCheck[cursor];
      cursor += 1;
      const outcome = await probeEndpointFromChina({
        server: endpoint.server,
        port: endpoint.port,
        protocol: endpoint.protocol,
        probeCount,
        packets,
        apiToken,
        fetchImpl,
        pollIntervalMs,
        pollTimeoutMs,
      });
      resultsByKey.set(endpoint.key, outcome);
      if (outcome.rateLimited || (Number.isFinite(outcome.rateLimitRemaining) && outcome.rateLimitRemaining < probeCount)) {
        rateLimited = true;
      }
    }
  }

  const workers = Math.max(1, Math.min(concurrency, toCheck.length));
  await Promise.all(Array.from({ length: workers }, () => worker()));

  let checkedEndpoints = 0;
  let reachableEndpoints = 0;
  let blockedEndpoints = 0;
  for (const outcome of resultsByKey.values()) {
    if (!outcome.checked) continue;
    checkedEndpoints += 1;
    if (outcome.reachable === true) reachableEndpoints += 1;
    else if (outcome.reachable === false) blockedEndpoints += 1;
  }

  const enriched = input.map((item) => {
    if (!item?.ok || !item.meta?.proxyDict) return item;
    const key = cnEndpointKey(item.meta.proxyDict);
    const outcome = key ? resultsByKey.get(key) : null;
    if (!outcome) {
      return {
        ...item,
        cn_probe: {
          checked: false,
          reachable: null,
          reason: rateLimited ? 'rate_limited' : 'budget_skipped',
        },
      };
    }
    return {
      ...item,
      cn_probe: {
        checked: Boolean(outcome.checked),
        reachable: outcome.reachable,
        protocol: outcome.protocol,
        probes_passed: outcome.probes_passed ?? 0,
        probes_total: outcome.probes_total ?? 0,
        avg_latency_ms: outcome.avg_latency_ms ?? null,
        ...(outcome.error ? { error: outcome.error } : {}),
      },
    };
  });

  const summary = {
    enabled: true,
    unique_endpoints: uniqueEndpoints.length,
    checked_endpoints: checkedEndpoints,
    reachable_endpoints: reachableEndpoints,
    blocked_endpoints: blockedEndpoints,
    skipped_budget: skippedBudget + Math.max(0, toCheck.length - resultsByKey.size),
    rate_limited: rateLimited,
  };
  log(`[free-pool] China reachability summary: ${JSON.stringify(summary)}`);
  return { probes: enriched, summary };
}
