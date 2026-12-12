import fs from 'node:fs';
import yaml from 'js-yaml';

import { toSingBoxOutbound } from './singbox.mjs';
import { dedupeTruncatedName } from './normalizer.mjs';

/**
 * Loads the published free-node pool and turns it into the relay (first hop)
 * members of the residential subscription.
 *
 * The free subscription is published independently and stays a standalone
 * artifact. This module only reads the generated free YAML so the
 * residential relay group can be backed by the same screened and ranked
 * nodes instead of the legacy airport feed.
 */

// Node types that mihomo can use as a `dialer-proxy` first hop. mihomo dials
// the next hop through the dialer whatever protocol it speaks, so every
// protocol the free feed publishes is eligible here. The sing-box side is
// narrower because it only implements a subset of them.
export const RELAY_PROXY_TYPES = new Set([
  'http',
  'https',
  'socks5',
  'socks',
  'ss',
  'shadowsocks',
  'vmess',
  'vless',
  'trojan',
  'hysteria2',
  'hy2',
]);

const DEFAULT_RELAY_GROUP = '中转-测速';

function sanitizeName(name) {
  return String(name || '')
    .replace(/[:{}\[\],&*#?|<>!=%@`"'\\]/g, '')
    .replace(/\s+/g, '-')
    .slice(0, 62);
}

/**
 * Picks the relay-capable proxies out of a parsed free-node YAML.
 *
 * Returns entries in the published order, so the upstream ranking (purity
 * first, then connectivity, then latency) is preserved.
 */
export function selectRelayCandidates(freeConfig, { limit = 0 } = {}) {
  const proxies = Array.isArray(freeConfig?.proxies) ? freeConfig.proxies : [];
  const selected = [];
  const seen = new Set();
  for (const proxy of proxies) {
    if (!proxy || typeof proxy !== 'object') continue;
    const type = String(proxy.type || '').trim().toLowerCase();
    if (!RELAY_PROXY_TYPES.has(type)) continue;
    const name = String(proxy.name || '').trim();
    if (!name) continue;
    const server = String(proxy.server || '').trim();
    const port = Number(proxy.port);
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    // http/socks authenticate with a username/password pair: half-filled
    // pairs cannot authenticate and drop, while fully anonymous exits are
    // legitimate free-pool members and must survive. Requiring both halves
    // unconditionally used to discard every credential-less relay. Tunnel
    // protocols (ss/trojan/vmess/vless/hysteria2) carry a password or uuid
    // without any username, so only a stray username-only entry drops there.
    const username = String(proxy.username || '');
    const password = String(proxy.password || '');
    const usesCredentialPair = type === 'http' || type === 'https' || type === 'socks5' || type === 'socks';
    if (usesCredentialPair) {
      if ((username && !password) || (password && !username)) continue;
    } else if (username && !password) {
      continue;
    }
    if (seen.has(name)) continue;
    seen.add(name);
    selected.push({ proxy, type, name });
    if (limit > 0 && selected.length >= limit) break;
  }
  return selected;
}

/**
 * Builds the relay node list for both kernels.
 *
 * Mihomo keeps the original proxy definition so the node can still be used
 * directly. sing-box only supports a subset of protocols, so unsupported
 * types are dropped there instead of producing a broken outbound.
 */
export function buildRelayMembers(freeConfig, {
  limit = 0,
  groupName = DEFAULT_RELAY_GROUP,
  namePrefix = '中转-免费',
} = {}) {
  const candidates = selectRelayCandidates(freeConfig, { limit });
  const mihomo = [];
  const singBox = [];
  const usedNames = new Set();

  for (const [index, candidate] of candidates.entries()) {
    const { proxy, type, name } = candidate;
    let relayName = sanitizeName(`${namePrefix}-${String(index + 1).padStart(3, '0')}-${name}`);
    relayName = dedupeTruncatedName(relayName, usedNames);
    usedNames.add(relayName);

    const node = structuredClone(proxy);
    node.name = relayName;
    node.udp = false;
    mihomo.push(node);

    const outbound = toRelaySingBoxOutbound(node, type);
    if (outbound) singBox.push(outbound);
  }

  return {
    groupName,
    mihomoProxies: mihomo,
    singBoxOutbounds: singBox,
    total: candidates.length,
  };
}

/**
 * Converts a relay-capable proxy into a sing-box outbound. Only the protocols
 * that sing-box implements natively are converted; the rest are skipped so
 * the generated config never references a missing outbound.
 */
function toRelaySingBoxOutbound(node, type) {
  const tag = node.name;
  if (type === 'http' || type === 'https') {
    return {
      type: 'http',
      tag,
      server: node.server,
      server_port: Number(node.port),
      ...(node.username ? { username: node.username } : {}),
      ...(node.password ? { password: node.password } : {}),
      ...(node.tls ? { tls: { enabled: true, insecure: Boolean(node['skip-cert-verify']) } } : {}),
    };
  }
  if (type === 'socks5' || type === 'socks') {
    return {
      type: 'socks',
      tag,
      server: node.server,
      server_port: Number(node.port),
      version: '5',
      ...(node.username ? { username: node.username } : {}),
      ...(node.password ? { password: node.password } : {}),
    };
  }
  // The tunnel protocols reuse the repository-wide converter so the relay
  // members and the regular node list stay identical in sing-box.
  return toSingBoxOutbound(node, tag);
}

/**
 * Reads the generated free-node YAML. A missing or broken file is not fatal:
 * the residential subscription keeps its previous relay members.
 */
export function loadRelayPool(freeYamlPath, { limit = 0, groupName = DEFAULT_RELAY_GROUP } = {}) {
  let freeConfig = null;
  try {
    if (freeYamlPath && fs.existsSync(freeYamlPath)) {
      const raw = fs.readFileSync(freeYamlPath, 'utf8');
      if (raw.trim()) freeConfig = yaml.load(raw);
    }
  } catch {
    freeConfig = null;
  }
  if (!freeConfig) {
    return {
      available: false,
      groupName,
      mihomoProxies: [],
      singBoxOutbounds: [],
      total: 0,
    };
  }
  const built = buildRelayMembers(freeConfig, { limit, groupName });
  return {
    available: built.mihomoProxies.length > 0,
    groupName: built.groupName,
    mihomoProxies: built.mihomoProxies,
    singBoxOutbounds: built.singBoxOutbounds,
    total: built.total,
  };
}
