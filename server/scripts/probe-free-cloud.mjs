import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { ProxyAgent, fetch } from 'undici';
import yaml from 'js-yaml';
import { probeFreePoolFullTunnel } from '../src/cn_full_probe.mjs';
import { filterProbeCandidates, probeWithStability, requireProbeCandidates } from '../src/android_probe_runtime.mjs';

const inputPath = process.env.GNS_FREE_CANDIDATES_JSON;
const outputPath = process.env.GNS_FREE_CN_RESULTS_JSON;
const mihomo = process.env.MIHOMO_BIN;
if (!inputPath || !outputPath || !mihomo) throw new Error('Candidate, output and Linux Mihomo paths are required');
const artifact = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
const candidates = filterProbeCandidates(requireProbeCandidates(artifact.candidates));
const mixedPort = Number(process.env.SWCC_CLOUD_PROXY_PORT || 39192);
const controllerPort = Number(process.env.SWCC_CLOUD_CONTROLLER_PORT || 39193);
const controller = `http://127.0.0.1:${controllerPort}`;
const delayConcurrency = Number(process.env.SWCC_CLOUD_DELAY_CONCURRENCY || 48);
const delayTimeoutMs = Number(process.env.SWCC_CLOUD_DELAY_TIMEOUT_MS || 6000);
const probeTimeoutMs = Number(process.env.SWCC_CLOUD_PROBE_TIMEOUT_MS || 10000);
const executionDeadline = Date.now() + Number(process.env.SWCC_CLOUD_EXECUTION_TIMEOUT_MS || 15000000);
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'swcc-cloud-probe-'));
const proxies = candidates.map((meta, index) => ({ ...meta.proxyDict, name: `probe-${index}` }));
const config = {
  'mixed-port': mixedPort,
  'allow-lan': false,
  mode: 'global',
  'log-level': 'warning',
  ipv6: false,
  'external-controller': `127.0.0.1:${controllerPort}`,
  proxies,
  'proxy-groups': [
    { name: 'GLOBAL', type: 'select', proxies: proxies.map((proxy) => `group-${proxy.name}`) },
    ...proxies.map((proxy) => ({ name: `group-${proxy.name}`, type: 'select', proxies: [proxy.name] })),
  ],
  rules: ['MATCH,GLOBAL'],
};
const configPath = path.join(workDir, 'config.yaml');
fs.writeFileSync(configPath, yaml.dump(config, { lineWidth: -1 }), { mode: 0o600 });
const child = spawn(mihomo, ['-d', workDir, '-f', configPath], { stdio: 'inherit' });
let stopped = false;
const stop = () => {
  if (!stopped && child.exitCode === null) child.kill('SIGTERM');
  stopped = true;
};
process.once('SIGINT', stop);
process.once('SIGTERM', stop);
const results = [];
const save = () => fs.writeFileSync(outputPath, JSON.stringify({
  schema_version: 1,
  generated_at: new Date().toISOString(),
  device: 'github-ubuntu-cloud',
  network: 'github-hosted-runner',
  results,
}, null, 2));
const request = async (url, agent) => {
  const response = await fetch(url, { dispatcher: agent, signal: AbortSignal.timeout(probeTimeoutMs) });
  return { status: response.status, body: await response.text() };
};
try {
  const readyDeadline = Date.now() + 60000;
  for (;;) {
    try {
      if ((await fetch(`${controller}/version`, { signal: AbortSignal.timeout(1000) })).ok) break;
    } catch {}
    if (child.exitCode !== null) throw new Error('Cloud Mihomo exited before becoming ready');
    if (Date.now() >= readyDeadline) throw new Error('Cloud Mihomo startup timeout');
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  let cursor = 0;
  const delays = new Map();
  await Promise.all(Array.from({ length: delayConcurrency }, async () => {
    while (cursor < proxies.length && Date.now() < executionDeadline) {
      const index = cursor++;
      const proxy = proxies[index];
      const url = `${controller}/proxies/${encodeURIComponent(proxy.name)}/delay?timeout=${delayTimeoutMs}&url=${encodeURIComponent('https://www.gstatic.com/generate_204')}`;
      try {
        const response = await fetch(url, { signal: AbortSignal.timeout(delayTimeoutMs + 3000) });
        const body = await response.json();
        delays.set(proxy.name, response.ok && Number.isFinite(body.delay) ? body.delay : null);
      } catch {
        delays.set(proxy.name, null);
      }
    }
  }));
  let probeCursor = 0;
  const probeWorkers = Math.max(1, Math.min(Number(process.env.SWCC_CLOUD_PROBE_CONCURRENCY || 12), proxies.length));
  await Promise.all(Array.from({ length: probeWorkers }, async () => {
    while (probeCursor < proxies.length && Date.now() < executionDeadline) {
      const index = probeCursor++;
      const proxy = proxies[index];
      const delay = delays.get(proxy.name);
      if (!Number.isFinite(delay)) {
        results[index] = { fingerprint: candidates[index].fingerprint, name: proxy.name, checked: true,
          checked_at: new Date().toISOString(), device: 'github-ubuntu-cloud', ok: false, https: false, error: 'cloud_delay_failed' };
      } else {
        const agent = new ProxyAgent(`http://127.0.0.1:${mixedPort}`, { connections: 1 });
        try {
          results[index] = await probeWithStability(() => probeFreePoolFullTunnel({ ...candidates[index], name: proxy.name }, {
            device: 'github-ubuntu-cloud', timeoutMs: probeTimeoutMs,
            selectProxy: () => fetch(`${controller}/proxies/${encodeURIComponent(`group-${proxy.name}`)}`, { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: proxy.name }) }).then(async (response) => { if (!response.ok) throw new Error(`switch_${response.status}`); }),
            fetchEgressIp: async () => JSON.parse((await request('https://api.ipify.org?format=json', agent)).body).ip,
            fetchHttps: () => request('https://api.github.com/meta', agent),
          }));
        } finally { await agent.close().catch(() => {}); }
      }
      save();
      console.log(`[free-pool] cloud ${results.filter(Boolean).length}/${proxies.length} passed=${results.filter((row) => row?.ok).length}`);
    }
  }));
  save();
  console.log(JSON.stringify({ cloud: true, tested: results.filter(Boolean).length, passed: results.filter((row) => row?.ok).length }));
} finally {
  stop();
}
