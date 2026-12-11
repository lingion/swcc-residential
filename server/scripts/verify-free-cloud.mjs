import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const serverDir = fileURLToPath(new URL('..', import.meta.url));
import {
  isFullTunnelPass,
  mergeCloudProbeState,
  requireFinalCloudPass,
  selectCloudProbeBatch,
  selectFinalCloudGroup,
} from '../src/cloud_probe_runtime.mjs';

const dataDir = path.resolve(process.env.SWCC_CLOUD_DATA_DIR || path.join(serverDir, 'data'));
const candidates = JSON.parse(fs.readFileSync(process.env.GNS_FREE_CANDIDATES_JSON || path.join(dataDir, 'free-candidates.json'), 'utf8')).candidates;
const statePath = path.join(dataDir, 'free-cloud-state.json');
fs.rmSync(path.join(dataDir, 'free-candidates-final.json'), { force: true });
fs.rmSync(path.join(dataDir, 'free-cn-results-final.json'), { force: true });
const state = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, 'utf8')) : null;
const batch = selectCloudProbeBatch({ ...state, candidates }, Number(process.env.SWCC_CLOUD_BATCH_SIZE || 800));
const output = (ready) => {
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `ready=${ready}\n`);
};
const probe = (items, name) => {
  const inputPath = path.join(dataDir, `free-cloud-${name}-input.json`);
  const outputPath = path.join(dataDir, `free-cloud-${name}-results.json`);
  fs.writeFileSync(inputPath, JSON.stringify({ candidates: items }, null, 2));
  execFileSync(process.execPath, [process.env.SWCC_CLOUD_PROBE_SCRIPT || path.join(serverDir, 'scripts/probe-free-cloud.mjs')], {
    cwd: serverDir, stdio: 'inherit',
    env: { ...process.env, GNS_FREE_CANDIDATES_JSON: inputPath, GNS_FREE_CN_RESULTS_JSON: outputPath },
  });
  return JSON.parse(fs.readFileSync(outputPath, 'utf8'));
};

const first = batch.length ? probe(batch, 'batch') : { results: [] };
const passed = new Set(first.results.filter(isFullTunnelPass).map((row) => row.fingerprint));
const recheckCandidates = batch.filter((candidate) => passed.has(candidate.fingerprint));
await new Promise((resolve) => setTimeout(resolve, Number(process.env.SWCC_CLOUD_RECHECK_WAIT_MS || 30000)));
const recheck = recheckCandidates.length ? probe(recheckCandidates, 'recheck') : { results: [] };
const next = mergeCloudProbeState(state, candidates, first.results, recheck.results);
fs.writeFileSync(statePath, JSON.stringify(next, null, 2));

const minPublish = Number(process.env.SWCC_CLOUD_MIN_PUBLISH || 80);
let finalGroup;
for (let size = 100; size >= minPublish && !finalGroup; size -= 1) {
  try { finalGroup = selectFinalCloudGroup(next, size); } catch (error) { if (size === minPublish) console.log(error.message); }
}
if (!finalGroup) {
  console.log(JSON.stringify({ ready: false, verified: next.verified.length, candidates: next.candidates.length }));
  output(false);
} else {
  const finalAttempts = Number(process.env.SWCC_CLOUD_FINAL_ATTEMPTS || 10);
  const banked = new Map();
  const reserve = new Map(next.verified.map((candidate) => [candidate.fingerprint, candidate]));
  let handoff;
  for (let attempt = 0; attempt < finalAttempts; attempt += 1) {
    const finalResults = probe(finalGroup, 'final');
    for (const row of finalResults.results) if (isFullTunnelPass(row)) banked.set(row.fingerprint, row);
    const bankedRows = finalGroup.map((candidate) => banked.get(candidate.fingerprint)).filter(Boolean);
    if (bankedRows.length === finalGroup.length || attempt + 1 === finalAttempts) {
      finalGroup = finalGroup.filter((candidate) => banked.has(candidate.fingerprint));
      const rows = finalGroup.map((candidate) => banked.get(candidate.fingerprint));
      requireFinalCloudPass({ results: rows }, finalGroup, minPublish);
      handoff = { generated_at: finalResults.generated_at, results: rows };
      break;
    }
    const evidence = new Map(recheck.results.map((row) => [row.fingerprint, row]));
    for (const row of finalResults.results) evidence.set(row.fingerprint, row);
    const finalOrder = new Map(finalGroup.map((candidate, index) => [candidate.fingerprint, index]));
    for (const candidate of reserve.values()) {
      const row = evidence.get(candidate.fingerprint);
      if (isFullTunnelPass(row)) reserve.set(candidate.fingerprint, { ...candidate, cnProbe: row });
    }
    const replacementState = { evidence: [...evidence.values()], verified: [...reserve.values()] };
    const retained = finalGroup.filter((candidate) => banked.has(candidate.fingerprint));
    let additions = [];
    try {
      additions = selectFinalCloudGroup({ ...replacementState, verified: replacementState.verified.filter((candidate) => !finalOrder.has(candidate.fingerprint)) }, finalGroup.length - retained.length);
    } catch (error) {
      for (const candidate of replacementState.verified) {
        if (!finalOrder.has(candidate.fingerprint) && additions.length < finalGroup.length - retained.length) additions.push(candidate);
      }
    }
    finalGroup = [...retained, ...additions].sort((a, b) => (finalOrder.get(a.fingerprint) ?? 100) - (finalOrder.get(b.fingerprint) ?? 100));
    console.log(JSON.stringify({ final_refill: true, attempt: attempt + 1, banked: retained.length, probing: finalGroup.length - retained.length }));
    if (finalGroup.length === retained.length && retained.length < minPublish) requireFinalCloudPass({ results: bankedRows }, finalGroup, minPublish);
  }
  const finalCandidates = finalGroup.map((candidate) => ({ ...candidate, cnProbe: handoff.results.find((row) => row.fingerprint === candidate.fingerprint) }));
  fs.writeFileSync(path.join(dataDir, 'free-candidates-final.json'), JSON.stringify({ generated_at: handoff.generated_at, candidates: finalCandidates }, null, 2));
  fs.writeFileSync(path.join(dataDir, 'free-cn-results-final.json'), JSON.stringify({ ...handoff, schema_version: 1, device: 'github-ubuntu-cloud', network: 'github-hosted-runner' }, null, 2));
  output(true);
  console.log(JSON.stringify({ ready: true, full_tunnel_passes: handoff.results.length, identities: new Set(handoff.results.map((row) => row.fingerprint)).size }));
}
