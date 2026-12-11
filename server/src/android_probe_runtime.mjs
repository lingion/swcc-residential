export function requireProbeCandidates(candidates) {
  if (!Array.isArray(candidates) || candidates.length === 0) throw new Error('No free relay candidates to probe');
  return candidates;
}

const SHADOWSOCKS_CIPHERS = new Set([
  'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
  'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
  'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
  'chacha20', 'chacha20-ietf', 'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305', 'rc4-md5', 'salsa20',
  '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
]);

function hasValidShadowsocksKey(proxy) {
  if (!proxy.cipher.startsWith('2022-')) return true;
  const password = String(proxy.password || '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(password) || password.length % 4 !== 0) return false;
  return Buffer.from(password, 'base64').length === (proxy.cipher === '2022-blake3-aes-128-gcm' ? 16 : 32);
}

export function filterProbeCandidates(candidates) {
  return candidates.filter((candidate) => {
    const proxy = candidate?.proxyDict;
    const encryption = proxy?.encryption;
    if (proxy?.type === 'ss' && (!SHADOWSOCKS_CIPHERS.has(proxy.cipher) || !hasValidShadowsocksKey(proxy))) return false;
    if (['hysteria', 'hysteria2'].includes(proxy?.type) && proxy?.obfs && !proxy?.['obfs-password']) return false;
    return proxy?.type !== 'vless' || encryption === undefined || encryption === 'none';
  });
}

export async function probeWithStability(probe, { attempts = 2, wait = () => new Promise((resolve) => setTimeout(resolve, 10000)) } = {}) {
  let row;
  let stablePasses = 0;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (attempt > 0) await wait();
    row = await probe();
    stablePasses = row.ok && row.https ? stablePasses + 1 : 0;
    if (stablePasses === 0) return { ...row, stable_passes: 0 };
  }
  return { ...row, stable_passes: stablePasses };
}

export function createFlClashSession(adb, onSignal = () => {}, setExitCode = (code) => { process.exitCode = code; }) {
  let paused = false;
  let restored = false;
  const restore = () => {
    if (!paused || restored) return;
    restored = true;
    adb('shell', 'am force-stop com.follow.clash; monkey -p com.follow.clash 1');
  };
  for (const signal of ['SIGINT', 'SIGTERM']) {
    onSignal(signal, () => {
      restore();
      setExitCode(128 + (signal === 'SIGTERM' ? 15 : 2));
    });
  }
  return {
    pause() {
      if (paused) return;
      paused = true;
      adb('shell', 'am force-stop com.follow.clash');
    },
    restore,
    close: restore,
  };
}
