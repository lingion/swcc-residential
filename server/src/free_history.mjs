import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Normalizer } from './normalizer.mjs';
import { Parser } from './parser.mjs';
import { normalizeFreeNode } from './free_pool.mjs';

const DEFAULT_HISTORY_SOURCES = [
  { repo: 'ermaozi/get_subscribe', path: 'subscribe/clash.yml' },
  { repo: 'ripaojiedian/freenode', path: 'clash' },
  { repo: 'ts-sf/fly', path: 'v2' },
  { repo: 'Pawdroid/Free-servers', path: 'sub' },
  { repo: 'mahdibland/V2RayAggregator', path: 'Eternity' },
  { repo: 'mahdibland/V2RayAggregator', path: 'EternityBase' },
  { repo: 'mahdibland/V2RayAggregator', path: 'EternityAir' },
  { repo: 'peasoft/NoMoreWalls', path: 'list.txt' },
  { repo: 'free18/v2ray', path: 'c.yaml' },
  { repo: 'ALIILAPRO/v2rayNG-Config', path: 'sub.txt' },
  { repo: 'anaer/Sub', path: 'clash.yaml' },
];

export async function collectFreePoolHistory({ directory, sources = DEFAULT_HISTORY_SOURCES, fetch, retries = 3, wait, token, commitsPerSource = 10 } = {}) {
  const cached = new Map((await loadFreePoolHistorySnapshots(directory)).map((snapshot) => [snapshot.key, snapshot]));
  const errors = [];
  for (const source of sources) {
    const repoPath = `repos/${source.repo}`;
    try {
      const commits = await requestFreePoolHistoryJson(`https://api.github.com/${repoPath}/commits?path=${encodeURIComponent(source.path)}&per_page=${commitsPerSource}`, { fetch, retries, wait, token });
      let cursor = 0;
      await Promise.all(Array.from({ length: 5 }, async () => {
        while (cursor < commits.length) {
          const commit = commits[cursor++];
          const key = `${source.repo.replaceAll('/', '_')}_${commit.sha}`;
          if (cached.has(key)) continue;
          try {
            const info = await requestFreePoolHistoryJson(`https://api.github.com/${repoPath}/contents/${source.path}?ref=${commit.sha}`, { fetch, retries, wait, token });
            const nodes = Parser.parse(Buffer.from(info.content, 'base64').toString('utf8'))
              .map((node) => normalizeFreeNode(node, '[HISTORY]', source.repo))
              .filter((node) => node.valid).map((node) => node.meta);
            const snapshot = { key, repo: source.repo, sha: commit.sha, committedAt: commit.commit.committer.date, nodes };
            saveFreePoolHistorySnapshot(directory, snapshot);
            cached.set(key, snapshot);
          } catch (error) {
            errors.push({ key, error: error.message });
          }
        }
      }));
    } catch (error) {
      errors.push({ repo: source.repo, error: error.message });
    }
  }
  return { snapshots: [...cached.values()], errors };
}


export async function requestFreePoolHistoryJson(url, { fetch: fetchImpl = fetch, retries = 3, wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), token = process.env.GITHUB_TOKEN } = {}) {
  let lastError;
  for (let attempt = 1; attempt <= retries; attempt += 1) {
    try {
      const response = await fetchImpl(url, {
        headers: {
          accept: 'application/vnd.github+json',
          'user-agent': 'swcc-history-collector',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        signal: AbortSignal.timeout(45000),
      });
      if (!response.ok) throw new Error(`GitHub API returned ${response.status} ${response.statusText}`);
      return await response.json();
    } catch (error) {
      lastError = error;
      if (attempt < retries) await wait(250 * 2 ** (attempt - 1));
    }
  }
  throw lastError;
}

export function saveFreePoolHistorySnapshot(directory, snapshot) {
  if (!/^[a-zA-Z0-9_.-]+$/.test(snapshot?.key || '') || !Number.isFinite(Date.parse(snapshot.committedAt)) || !Array.isArray(snapshot.nodes)) {
    throw new Error('Invalid free history snapshot');
  }
  fs.mkdirSync(directory, { recursive: true });
  const target = path.join(directory, `${snapshot.key}.json`);
  const temporary = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify({ schema_version: 1, ...snapshot }));
  fs.renameSync(temporary, target);
}

export async function loadFreePoolHistorySnapshots(directory) {
  const snapshots = [];
  for (const file of await fs.promises.readdir(directory).catch(() => [])) {
    if (!file.endsWith('.json') || file.endsWith('.tmp')) continue;
    try {
      const snapshot = JSON.parse(await fs.promises.readFile(path.join(directory, file), 'utf8'));
      if (!snapshot.repo || !Number.isFinite(Date.parse(snapshot.committedAt)) || !Array.isArray(snapshot.nodes)) continue;
      snapshots.push(snapshot);
    } catch {}
  }
  return snapshots;
}


export function freeNodeIdentity(proxy) {
  const core = [
    proxy?.type || '', proxy?.server || '', String(proxy?.port || ''),
    proxy?.uuid || proxy?.password || '', proxy?.network || 'tcp',
    proxy?.sni || proxy?.servername || '', proxy?.['ws-opts']?.path || '',
  ].join('|');
  return crypto.createHash('sha256').update(core).digest('hex').slice(0, 16);
}

export function mergeFreePoolHistory(current, snapshots, { minimumHours = 24 } = {}) {
  const currentMap = new Map(current.map((candidate) => [freeNodeIdentity(candidate.proxyDict), candidate]));
  const observations = new Map();
  let invalidSnapshots = 0;
  for (const snapshot of snapshots) {
    if (!Number.isFinite(Date.parse(snapshot.committedAt))) {
      invalidSnapshots += 1;
      continue;
    }
    const seen = new Set();
    for (const node of snapshot.nodes || []) {
      const identity = freeNodeIdentity(node.proxyDict);
      if (seen.has(identity)) continue;
      seen.add(identity);
      const candidate = currentMap.get(identity) || { ...node, fingerprint: Normalizer.calculateFingerprint(node.proxyDict) };
      const observation = observations.get(identity) || { candidate, keys: [], repositories: new Set(), dates: [] };
      if (!currentMap.has(identity) && (observation.dates.length === 0 || Date.parse(snapshot.committedAt) > Math.max(...observation.dates.map(Date.parse)))) {
        observation.candidate = candidate;
      }
      observation.keys.push(snapshot.key);
      observation.repositories.add(snapshot.repo);
      observation.dates.push(snapshot.committedAt);
      observations.set(identity, observation);
    }
  }
  const candidates = [...observations.values()].map((observation) => ({
    ...observation.candidate,
    observed_snapshots: observation.keys.length,
    observed_repositories: [...observation.repositories],
    observed_sources: observation.keys,
    observed_committed_at: observation.dates,
    observed_span_hours: (Math.max(...observation.dates.map(Date.parse)) - Math.min(...observation.dates.map(Date.parse))) / 3600000,
  })).filter((candidate) => candidate.observed_span_hours >= minimumHours)
    .sort((a, b) => b.observed_span_hours - a.observed_span_hours);
  return { candidates, invalidSnapshots, rejected_short_history: observations.size - candidates.length };
}
