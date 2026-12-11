import test from 'node:test';
import assert from 'node:assert/strict';
import { buildCloudProbeConfig } from '../src/cloud_probe_config.mjs';

const candidates = ['first', 'second'].map((id) => ({
  fingerprint: id,
  proxyDict: { type: 'http', server: `${id}.example.com`, port: 443 },
}));

test('Cloud HTTPS traffic binds each candidate to its own Mihomo listener', () => {
  const { config, proxies, proxyPort } = buildCloudProbeConfig(candidates);
  assert.equal(config.mode, 'global');
  assert.deepEqual(proxies.map((proxy) => proxy.name), ['probe-0', 'probe-1']);
  assert.deepEqual(config.listeners, [
    { name: 'probe-0', type: 'mixed', port: 40000, listen: '127.0.0.1', proxy: 'probe-0' },
    { name: 'probe-1', type: 'mixed', port: 40001, listen: '127.0.0.1', proxy: 'probe-1' },
  ]);
  assert.equal(proxyPort(0), 40000);
  assert.equal(proxyPort(1), 40001);
  assert.equal(config.listeners.some((listener) => listener.proxy === 'GLOBAL'), false);
});

test('Cloud listener ports remain unique across a full 800-candidate batch', () => {
  const input = Array.from({ length: 800 }, (_, index) => ({
    fingerprint: `node-${index}`,
    proxyDict: { type: 'http', server: `${index}.example.com`, port: 443 },
  }));
  const { config, proxyPort } = buildCloudProbeConfig(input, 42000);
  assert.equal(new Set(config.listeners.map((listener) => listener.port)).size, 800);
  assert.equal(proxyPort(799), 42799);
  assert.equal(config.listeners[799].proxy, 'probe-799');
});
