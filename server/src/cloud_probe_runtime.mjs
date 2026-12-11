import net from 'node:net';

export function isFullTunnelPass(row) {
  return row?.checked === true && row.ok === true && row.https === true
    && row.stable_passes === 2 && net.isIP(String(row.egress_ip || '')) !== 0;
}

export function mergeCloudProbeState(state, candidates, batchResults, recheckResults) {
  const known = new Map((state?.candidates || []).map((candidate) => [candidate.fingerprint, candidate]));
  for (const candidate of candidates) known.set(candidate.fingerprint, candidate);
  const evidence = new Map((state?.evidence || []).map((row) => [row.fingerprint, row]));
  for (const row of [...batchResults, ...recheckResults]) evidence.set(row.fingerprint, row);
  const verified = new Map((state?.verified || []).map((candidate) => [candidate.fingerprint, candidate]));
  for (const row of recheckResults) {
    if (!isFullTunnelPass(row)) continue;
    const candidate = known.get(row.fingerprint);
    if (!candidate) throw new Error(`Missing candidate for verified result ${row.fingerprint}`);
    verified.set(candidate.fingerprint, { ...candidate, cnProbe: row });
  }
  return {
    schema_version: 1,
    generated_at: new Date().toISOString(),
    candidates: [...known.values()],
    evidence: [...evidence.values()],
    verified: [...verified.values()],
  };
}

function roundRobinSources(candidates) {
  const groups = new Map();
  for (const candidate of candidates) {
    const key = candidate.observed_repositories?.[0] || candidate.meta?.sourceName || 'current';
    if (!groups.has(key)) groups.set(key, new Map());
    const protocol = candidate.proxyDict?.type || 'unknown';
    if (!groups.get(key).has(protocol)) groups.get(key).set(protocol, []);
    groups.get(key).get(protocol).push(candidate);
  }
  const buckets = [...groups.values()].map((protocols) => {
    const queues = [...protocols.values()];
    const size = queues.reduce((total, queue) => total + queue.length, 0);
    const items = [];
    for (let index = 0; items.length < size; index += 1) {
      for (const queue of queues) if (queue[index]) items.push(queue[index]);
    }
    return items;
  });
  const selected = [];
  for (let index = 0; selected.length < candidates.length; index += 1) {
    for (const bucket of buckets) if (bucket[index]) selected.push(bucket[index]);
  }
  return selected;
}

export function selectCloudProbeBatch(state, limit = 1000) {
  const evidence = new Map((state?.evidence || []).map((row) => [row.fingerprint, row]));
  const verified = new Set((state?.verified || []).map((candidate) => candidate.fingerprint));
  const eligible = state?.candidates || [];
  const recovery = eligible.filter((candidate) => verified.has(candidate.fingerprint));
  const fresh = roundRobinSources(eligible.filter((candidate) => !evidence.has(candidate.fingerprint)));
  const retries = roundRobinSources(eligible.filter((candidate) => !verified.has(candidate.fingerprint) && evidence.has(candidate.fingerprint)));
  const selected = [...recovery, ...fresh, ...retries].slice(0, limit);
  const fingerprints = new Set(selected.map((candidate) => candidate.fingerprint));
  if (fingerprints.size !== selected.length) throw new Error('Cloud probe batch contains duplicate identities');
  return selected;
}

export function selectFinalCloudGroup(state, size = 100, maxPerEgress = 10) {
  const evidence = new Map((state?.evidence || []).map((row) => [row.fingerprint, row]));
  const passing = (state?.verified || []).filter((candidate) => isFullTunnelPass(evidence.get(candidate.fingerprint)));
  const selected = [];
  const egressCounts = new Map();
  for (const candidate of passing) {
    const egress = evidence.get(candidate.fingerprint).egress_ip;
    const count = egressCounts.get(egress) || 0;
    if (count >= maxPerEgress) continue;
    selected.push(candidate);
    egressCounts.set(egress, count + 1);
    if (selected.length === size) break;
  }
  if (selected.length !== size) throw new Error(`Cloud verification has ${selected.length} current passes; ${size} required`);
  return selected;
}

export function requireFinalCloudPass(results, expectedCandidates, size = 100) {
  const rows = results?.results || [];
  const expected = new Set(expectedCandidates.map((candidate) => candidate.fingerprint));
  const identities = new Set(rows.map((row) => row.fingerprint));
  if (rows.length !== size || expected.size !== size || identities.size !== size
    || [...expected].some((fingerprint) => !identities.has(fingerprint))
    || [...expected].some((fingerprint) => !identities.has(fingerprint))
    || !rows.every(isFullTunnelPass)) {
    const passed = new Set(rows.filter(isFullTunnelPass).map((row) => row.fingerprint));
    const passedExpected = [...expected].filter((fingerprint) => passed.has(fingerprint)).length;
    throw new Error(`Final cloud group failed: ${passedExpected}/${size} full-tunnel passes for the expected identities`);
  }
  return true;
}
