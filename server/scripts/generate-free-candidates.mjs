import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  collectFreePoolCandidates,
  loadFreePoolConfig,
} from '../src/free_pool.mjs';
import { mergeFreePoolHistory } from '../src/free_history.mjs';
import { collectFreePoolGitHistory } from '../src/free_git_history.mjs';
import { Normalizer } from '../src/normalizer.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const freePool = loadFreePoolConfig(path.join(root, 'config/free-pool.json'), process.env.GNS_FREE_POOL_JSON || '');
if (!freePool) throw new Error('Free node pool is not configured');
Normalizer.setHmacSecret(process.env.GNS_HMAC_SECRET || '');
const { candidates: currentCandidates, perSource, errors } = await collectFreePoolCandidates(freePool);
for (const error of errors) console.error(`[free-pool] source ${error.source} failed: ${error.error}`);
const historyDirectory = process.env.GNS_FREE_HISTORY_DIR || path.join(root, 'data/free-history');
const history = await collectFreePoolGitHistory({
  directory: historyDirectory,
  commitsPerSource: Number(process.env.GNS_FREE_HISTORY_COMMITS || 300),
});
for (const error of history.errors) console.error(`[free-pool] history ${error.repo || error.key} failed: ${error.error}`);
const merged = mergeFreePoolHistory(currentCandidates, history.snapshots);
const candidates = merged.candidates;
const artifact = {
  schema_version: 1,
  generated_at: new Date().toISOString(),
  candidates,
  per_source: perSource,
  history: {
    minimum_hours: 24,
    snapshots: history.snapshots.length,
    invalid_snapshots: merged.invalidSnapshots,
    rejected_short_history: merged.rejected_short_history,
  },
};
const output = process.env.GNS_FREE_CANDIDATES_JSON || path.join(root, 'data/free-candidates.json');
fs.mkdirSync(path.dirname(output), { recursive: true });
fs.writeFileSync(output, JSON.stringify(artifact, null, 2));
console.log(`[free-pool] exported ${candidates.length} unique candidates for complete mainland screening`);
