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

let finalGroup;
try { finalGroup = selectFinalCloudGroup(next); } catch (error) { console.log(error.message); }
if (!finalGroup) {
  console.log(JSON.stringify({ ready: false, verified: next.verified.length, candidates: next.candidates.length }));
  output(false);
} else {
  const finalResults = probe(finalGroup, 'final');
  requireFinalCloudPass(finalResults, finalGroup);
  const finalCandidates = finalGroup.map((candidate) => ({ ...candidate, cnProbe: finalResults.results.find((row) => row.fingerprint === candidate.fingerprint) }));
  fs.writeFileSync(path.join(dataDir, 'free-candidates-final.json'), JSON.stringify({ generated_at: finalResults.generated_at, candidates: finalCandidates }, null, 2));
  fs.writeFileSync(path.join(dataDir, 'free-cn-results-final.json'), JSON.stringify(finalResults, null, 2));
  output(true);
  console.log(JSON.stringify({ ready: true, full_tunnel_passes: 100, identities: new Set(finalResults.results.map((row) => row.fingerprint)).size }));
}
