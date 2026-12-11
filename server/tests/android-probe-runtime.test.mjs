import test from 'node:test';
import assert from 'node:assert/strict';
import { createFlClashSession, filterProbeCandidates, probeWithStability, requireProbeCandidates } from '../src/android_probe_runtime.mjs';

test('Android probing excludes VLESS encryption modes rejected by Mihomo', () => {
  const compatible = { proxyDict: { type: 'vless', encryption: 'none' } };
  const incompatible = { proxyDict: { type: 'vless', encryption: 'mlkem768x25519plus.native.0rtt.key' } };
  assert.deepEqual(filterProbeCandidates([compatible, incompatible]), [compatible]);
});

test('Android probing excludes Hysteria obfuscation without the required password', () => {
  const compatible = { proxyDict: { type: 'hysteria2', obfs: 'salamander', 'obfs-password': 'secret' } };
  const incomplete = { proxyDict: { type: 'hysteria2', obfs: 'salamander' } };
  assert.deepEqual(filterProbeCandidates([compatible, incomplete]), [compatible]);
});

test('Android probing excludes unsupported and corrupted Shadowsocks cipher names', () => {
  const compatible = { proxyDict: { type: 'ss', cipher: 'chacha20-ietf-poly1305' } };
  const incompatible = { proxyDict: { type: 'ss', cipher: 'chacha20-poly1305' } };
  const corrupted = { proxyDict: { type: 'ss', cipher: '\u0000\u001f密文\u007f' } };
  const pseudoProtocol = { proxyDict: { type: 'ss', cipher: 'ss' } };
  assert.deepEqual(filterProbeCandidates([compatible, incompatible, corrupted, pseudoProtocol]), [compatible]);
});

test('Android probing excludes malformed Shadowsocks 2022 Base64 keys', () => {
  const compatible = { proxyDict: { type: 'ss', cipher: '2022-blake3-chacha20-poly1305', password: Buffer.alloc(32).toString('base64') } };
  const invalidEncoding = { proxyDict: { type: 'ss', cipher: '2022-blake3-chacha20-poly1305', password: 'bad-key' } };
  const invalidLength = { proxyDict: { type: 'ss', cipher: '2022-blake3-chacha20-poly1305', password: Buffer.alloc(16).toString('base64') } };
  assert.deepEqual(filterProbeCandidates([compatible, invalidEncoding, invalidLength]), [compatible]);
});

test('Empty candidates fail before starting Android probing', () => {
  assert.throws(() => requireProbeCandidates([]), /No free relay candidates to probe/);
});

test('A transient single success cannot publish; consecutive full-tunnel passes are required', async () => {
  const responses = [{ ok: true, https: true }, { ok: false, https: false, error: 'device_delay_failed' }, { ok: true, https: true }, { ok: true, https: true }];
  const transient = await probeWithStability(() => responses.shift(), { attempts: 2, wait: async () => {} });
  const stable = await probeWithStability(() => responses.shift(), { attempts: 2, wait: async () => {} });
  assert.equal(transient.ok, false);
  assert.equal(stable.ok, true);
  assert.equal(stable.stable_passes, 2);
});


test('Android probing pauses FlClash first and restores it on cancellation and close', () => {
  const calls = [];
  const listeners = new Map();
  const session = createFlClashSession((...args) => calls.push(args), (signal, fn) => listeners.set(signal, fn), () => {});
  session.pause();
  session.close();
  session.restore();
  listeners.get('SIGTERM')();
  assert.deepEqual(calls, [
    ['shell', 'am force-stop com.follow.clash'],
    ['shell', 'am force-stop com.follow.clash; monkey -p com.follow.clash 1'],
  ]);
});
