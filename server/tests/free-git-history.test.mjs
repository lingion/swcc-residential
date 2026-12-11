import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { collectFreePoolGitHistory } from '../src/free_git_history.mjs';

const yaml = 'proxies:\n  - name: public-node\n    type: trojan\n    server: same.example\n    port: 443\n    password: pw';

test('Git history collector restores dated snapshots with retries and at most five workers', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-git-history-'));
  let active = 0;
  let maximum = 0;
  let attempts = 0;
  const calls = [];
  const gitExec = async (args) => {
    calls.push(args);
    if (args[0] === 'clone') return '';
    if (args[0] === '-C' && args[2] === 'log') {
      return Array.from({ length: 8 }, (_, index) => `${String(index).repeat(40)}|2026-12-${String(index + 1).padStart(2, '0')}T00:00:00Z`).join('\n');
    }
    active += 1;
    maximum = Math.max(maximum, active);
    await new Promise((resolve) => setTimeout(resolve, 5));
    active -= 1;
    attempts += 1;
    if (attempts === 1) throw new Error('temporary blob failure');
    return yaml;
  };
  const result = await collectFreePoolGitHistory({
    directory,
    sources: [{ repo: 'owner/repo', path: 'clash.yml' }],
    gitExec,
    retries: 2,
    wait: () => Promise.resolve(),
  });
  assert.equal(result.snapshots.length, 8);
  assert.equal(result.errors.length, 0);
  assert.equal(maximum, 5);
  assert.equal(calls.filter((args) => args[0] === 'clone')[0].at(-1), path.join(directory, 'repos', 'owner_repo'));
  assert.equal(result.snapshots.every((snapshot) => snapshot.nodes[0].proxyDict.server === 'same.example'), true);
  const cached = await collectFreePoolGitHistory({ directory, sources: [{ repo: 'owner/repo', path: 'clash.yml' }], gitExec, retries: 1 });
  assert.equal(cached.snapshots.length, 8);
  assert.equal(cached.errors.length, 0);
});

test('Different files in the same repository commit keep independent history snapshots', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-git-paths-'));
  const sources = [
    { repo: 'owner/repo', path: 'first.yml' },
    { repo: 'owner/repo', path: 'second.yml' },
  ];
  const gitExec = async (args) => {
    if (args[0] === 'clone') return '';
    if (args[2] === 'log') return 'a'.repeat(40) + '|2026-12-03T00:00:00Z';
    return yaml.replace('same.example', args.at(-1).endsWith(':first.yml') ? 'first.example' : 'second.example');
  };
  const result = await collectFreePoolGitHistory({ directory, sources, gitExec, retries: 1 });
  assert.equal(result.snapshots.length, 2);
  assert.deepEqual(result.snapshots.map((snapshot) => snapshot.nodes[0].proxyDict.server).sort(), ['first.example', 'second.example']);
});
