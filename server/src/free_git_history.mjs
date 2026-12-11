import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Parser } from './parser.mjs';
import { normalizeFreeNode } from './free_pool.mjs';
import { loadFreePoolHistorySnapshots, saveFreePoolHistorySnapshot } from './free_history.mjs';

const execFileAsync = promisify(execFile);

export const DEFAULT_GIT_HISTORY_SOURCES = [
  { repo: 'ermaozi/get_subscribe', path: 'subscribe/clash.yml' },
  { repo: 'ripaojiedian/freenode', path: 'clash' },
  { repo: 'ts-sf/fly', path: 'v2' },
  { repo: 'mahdibland/V2RayAggregator', path: 'Eternity' },
  { repo: 'mahdibland/V2RayAggregator', path: 'EternityBase' },
  { repo: 'mahdibland/V2RayAggregator', path: 'EternityAir' },
  { repo: 'snakem982/proxypool', path: 'source/clash-meta-2.yaml' },
  { repo: 'snakem982/proxypool', path: 'source/v2ray-2.txt' },
  { repo: 'kooker/FreeSubsCheck', path: 'mihomo.yaml' },
  { repo: 'kooker/FreeSubsCheck', path: 'base64.txt' },
  { repo: 'peasoft/NoMoreWalls', path: 'list.txt' },
  { repo: 'free18/v2ray', path: 'c.yaml' },
  { repo: 'ALIILAPRO/v2rayNG-Config', path: 'sub.txt' },
];

async function defaultGitExec(args) {
  const { stdout } = await execFileAsync('git', args, { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024, timeout: 45000 });
  return stdout;
}

async function retry(operation, retries, wait) {
  let lastError;
  for (let attempt = 1; attempt <= retries; attempt += 1) {
    try { return await operation(); } catch (error) {
      lastError = error;
      if (attempt < retries) await wait(250 * 2 ** (attempt - 1));
    }
  }
  throw lastError;
}

export async function collectFreePoolGitHistory({
  directory,
  sources = DEFAULT_GIT_HISTORY_SOURCES,
  commitsPerSource = 300,
  retries = 3,
  wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  gitExec = defaultGitExec,
  remote = 'https://gh.qdp.qzz.io',
} = {}) {
  const cached = new Map((await loadFreePoolHistorySnapshots(directory)).map((snapshot) => [snapshot.key, snapshot]));
  const errors = [];
  const repositories = new Map();
  for (const source of sources) {
    if (!repositories.has(source.repo)) {
      const repositoryPath = path.join(directory, 'repos', source.repo.replaceAll('/', '_'));
      const marker = path.join(repositoryPath, '.git');
      if (!fs.existsSync(marker)) {
        fs.mkdirSync(path.dirname(repositoryPath), { recursive: true });
        try { await gitExec(['clone', '--filter=blob:none', `${remote}/${source.repo}.git`, repositoryPath]); }
        catch (error) { errors.push({ repo: source.repo, error: error.message }); repositories.set(source.repo, null); continue; }
      }
      repositories.set(source.repo, repositoryPath);
    }
    const repositoryPath = repositories.get(source.repo);
    if (!repositoryPath) continue;
    try {
      const output = await gitExec(['-C', repositoryPath, 'log', '--all', `--format=%H|%cI`, `-${commitsPerSource}`, '--', source.path]);
      const commits = output.trim().split('\n').filter(Boolean).map((row) => {
        const separator = row.indexOf('|');
        return { sha: row.slice(0, separator), committedAt: row.slice(separator + 1) };
      });
      let cursor = 0;
      await Promise.all(Array.from({ length: 5 }, async () => {
        while (cursor < commits.length) {
          const commit = commits[cursor++];
          const key = `${source.repo.replaceAll('/', '_')}_${commit.sha}_${Buffer.from(source.path).toString('hex')}`;
          if (cached.has(key)) continue;
          try {
            const text = await retry(() => gitExec(['-C', repositoryPath, 'show', `${commit.sha}:${source.path}`]), retries, wait);
            const nodes = Parser.parse(text).map((node) => normalizeFreeNode(node, '[HISTORY]', source.repo)).filter((node) => node.valid).map((node) => node.meta);
            const snapshot = { key, repo: source.repo, sha: commit.sha, committedAt: commit.committedAt, nodes };
            saveFreePoolHistorySnapshot(directory, snapshot);
            cached.set(key, snapshot);
          } catch (error) { errors.push({ key, error: error.message }); }
        }
      }));
    } catch (error) { errors.push({ repo: source.repo, error: error.message }); }
  }
  return { snapshots: [...cached.values()], errors };
}
