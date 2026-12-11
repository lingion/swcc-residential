export function buildCloudProbeConfig(candidates, basePort = 40000) {
  const proxies = candidates.map((meta, index) => ({ ...meta.proxyDict, name: `probe-${index}` }));
  const config = {
    'allow-lan': false,
    mode: 'global',
    'log-level': 'warning',
    ipv6: false,
    proxies,
    listeners: proxies.map((proxy, index) => ({
      name: proxy.name,
      type: 'mixed',
      port: basePort + index,
      listen: '127.0.0.1',
      proxy: proxy.name,
    })),
  };
  return { config, proxies, proxyPort: (index) => basePort + index };
}
