import net from 'node:net';
import { fetch } from 'undici';

export function mergeFreePoolCnProbes(probes, artifact, {
  now = new Date(),
  maxAgeMs = 6 * 60 * 60 * 1000,
} = {}) {
  const input = Array.isArray(probes) ? probes : [];
  const generatedAt = Date.parse(artifact?.generated_at || '');
  if (!Number.isFinite(generatedAt) || now.getTime() - generatedAt > maxAgeMs || generatedAt > now.getTime() + 300000) {
    throw new Error('Mainland verification artifact is stale or has an invalid timestamp');
  }
  const results = new Map();
  for (const row of artifact?.results || []) {
    if (row?.fingerprint) results.set(row.fingerprint, row);
  }
  const missing = input.filter((item) => !results.has(item?.meta?.fingerprint || item?.fingerprint));
  if (missing.length > 0) throw new Error(`Mainland verification left ${missing.length} candidates uncovered`);
  const merged = input.map((item) => {
    const fingerprint = item?.meta?.fingerprint || item?.fingerprint;
    const row = results.get(fingerprint);
    if (row.checked !== true) throw new Error(`Mainland candidate ${fingerprint} is unchecked`);
    if (row.ok === true && (row.https !== true || row.stable_passes !== 2 || net.isIP(String(row.egress_ip || '')) === 0)) {
      throw new Error(`Mainland candidate ${fingerprint} lacks stable HTTPS or egress IP evidence`);
    }
    return {
      ...item,
      meta: item?.meta || item,
      ok: row.ok === true,
      egress_ip: row.egress_ip || null,
      latency_ms: row.delay_ms ?? 0,
      connectivity_score: row.ok === true ? 100 : 0,
      cn_full_probe: { ...row },
    };
  });
  return {
    probes: merged,
    summary: {
      generated_at: artifact.generated_at,
      device: artifact.device || '',
      network: artifact.network || '',
      candidates: input.length,
      checked: merged.length,
      passed: merged.filter((item) => item.cn_full_probe.ok).length,
      missing: 0,
    },
  };
}

export async function probeFreePoolFullTunnel(candidate, {
  device = '',
  timeoutMs = 12000,
  selectProxy,
  fetchEgressIp,
  fetchHttps,
} = {}) {
  const started = Date.now();
  const row = {
    fingerprint: candidate?.meta?.fingerprint || candidate?.fingerprint,
    name: candidate?.name || candidate?.meta?.sourceName || '',
    checked: true,
    checked_at: new Date().toISOString(),
    device,
    ok: false,
  };
  try {
    await selectProxy();
    row.egress_ip = await fetchEgressIp({ timeoutMs });
    if (net.isIP(String(row.egress_ip || '')) === 0) throw new Error('egress_ip_unavailable');
    const response = await fetchHttps({ timeoutMs });
    row.status = response.status;
    row.https = response.status >= 200 && response.status < 300
      && response.body.includes('verifiable_password_authentication');
    row.ok = row.https;
    if (!row.ok) row.error = 'fixed_body_mismatch';
  } catch (error) {
    row.error = error?.cause?.code || error?.cause?.message || error?.message || 'probe_failed';
  }
  row.delay_ms = Date.now() - started;
  return row;
}

export async function fetchJson(url, options = {}) {
  const response = await fetch(url, options);
  const body = await response.text();
  if (!response.ok) throw new Error(`http_${response.status}`);
  return JSON.parse(body);
}
