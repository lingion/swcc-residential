import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { ProxyAgent, fetch } from 'undici';
import yaml from 'js-yaml';
import { probeFreePoolFullTunnel } from '../src/cn_full_probe.mjs';
import { createFlClashSession, filterProbeCandidates, probeWithStability, requireProbeCandidates } from '../src/android_probe_runtime.mjs';

const inputPath = process.env.GNS_FREE_CANDIDATES_JSON;
const outputPath = process.env.GNS_FREE_CN_RESULTS_JSON;
const device = process.env.SWCC_ANDROID_SERIAL;
const mihomo = process.env.SWCC_ANDROID_MIHOMO || '/data/local/tmp/swcc-mihomo';
const workDir = process.env.SWCC_ANDROID_WORKDIR || '/data/local/tmp/swcc-free-test';
const localProxyPort = Number(process.env.SWCC_ANDROID_PROXY_PORT || 39192);
const localControllerPort = Number(process.env.SWCC_ANDROID_CONTROLLER_PORT || 39193);
const delayConcurrency = Number(process.env.SWCC_ANDROID_DELAY_CONCURRENCY || 24);
const delayTimeoutMs = Number(process.env.SWCC_ANDROID_DELAY_TIMEOUT_MS || 8000);
const probeTimeoutMs = Number(process.env.SWCC_ANDROID_PROBE_TIMEOUT_MS || 12000);
const executionDeadline = Date.now() + Number(process.env.SWCC_ANDROID_EXECUTION_TIMEOUT_MS || 4800000);
if (!inputPath || !outputPath || !device) throw new Error('Candidate, output and Android serial paths are required');
const artifact = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
const candidates = filterProbeCandidates(requireProbeCandidates(artifact.candidates));
const controller = `http://127.0.0.1:${localControllerPort}`;
const adb = (...args) => execFileSync('adb', ['-s', device, ...args], { encoding: 'utf8' });
const flClash = createFlClashSession(adb, (signal, handler) => process.once(signal, handler));
flClash.pause();
const proxies = candidates.map((meta, index) => ({ ...meta.proxyDict, name: `probe-${index}` }));
const config = {
  'mixed-port': localProxyPort,
  'allow-lan': false,
  mode: 'global',
  'log-level': 'warning',
  ipv6: false,
  'external-controller': `127.0.0.1:${localControllerPort}`,
  proxies,
  'proxy-groups': [{ name: 'GLOBAL', type: 'select', proxies: proxies.map((proxy) => proxy.name) }],
  rules: ['MATCH,GLOBAL'],
};
const localConfig = `${outputPath}.config.yaml`;
fs.writeFileSync(localConfig, yaml.dump(config, { lineWidth: -1 }));
adb('shell', `mkdir -p ${workDir}`);
adb('push', localConfig, `${workDir}/config.yaml`);
adb('forward', `tcp:${localProxyPort}`, `tcp:${localProxyPort}`);
adb('forward', `tcp:${localControllerPort}`, `tcp:${localControllerPort}`);
const child = spawn('adb', ['-s', device, 'shell', `${mihomo} -d ${workDir} -f ${workDir}/config.yaml`], { stdio: 'inherit' });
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
  generated_at: new Date().toISOString(), device,
  network: process.env.SWCC_ANDROID_NETWORK || '',
  results,
}, null, 2));
const request = async (url, agent) => {
  const response = await fetch(url, { dispatcher: agent, signal: AbortSignal.timeout(probeTimeoutMs) });
  return { status: response.status, body: await response.text() };
};
try {
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    try {
      if ((await fetch(`${controller}/version`, { signal: AbortSignal.timeout(1000) })).ok) break;
    } catch {}
    if (child.exitCode !== null) throw new Error('Android Mihomo exited before becoming ready');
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
  for (const [index, proxy] of proxies.entries()) {
    const delay = delays.get(proxy.name);
    const position = results.length;
    if (!Number.isFinite(delay)) {
      results[position] = { fingerprint: candidates[index].fingerprint,
        name: proxy.name, checked: true, checked_at: new Date().toISOString(), device, ok: false, https: false, error: 'device_delay_failed' };
    } else {
      const agent = new ProxyAgent(`http://127.0.0.1:${localProxyPort}`, { connections: 1 });
      try {
        results[position] = await probeWithStability(() => probeFreePoolFullTunnel({ ...candidates[index], name: proxy.name }, {
          device, timeoutMs: probeTimeoutMs,
          selectProxy: () => fetch(`${controller}/proxies/GLOBAL`, { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: proxy.name }) }).then(async (response) => { if (!response.ok) throw new Error(`switch_${response.status}`); }),
          fetchEgressIp: async () => JSON.parse((await request('https://api.ipify.org?format=json', agent)).body).ip,
          fetchHttps: () => request('https://api.github.com/meta', agent),
        }));
      } finally { await agent.close().catch(() => {}); }
    }
    save();
    console.log(`[free-pool] Android ${results.length}/${proxies.length} passed=${results.filter((row) => row.ok).length}`);
  }
  for (const [index, candidate] of candidates.entries()) {
    if (results.some((row) => row.fingerprint === candidate.fingerprint)) continue;
    results.push({ fingerprint: candidate.fingerprint, checked: true, checked_at: new Date().toISOString(),
      device, ok: false, https: false, error: 'device_deadline_exceeded' });
  }
  save();
  console.log(JSON.stringify({ device, tested: results.length, passed: results.filter((row) => row.ok).length }));
} finally {
  stop();
  flClash.restore();
}
