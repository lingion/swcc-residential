import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';
import { loadResidentialConfig } from '../src/residential.mjs';

/**
 * Asserts the published artifacts maintain strict token/pool isolation:
 *
 * 1. The main subscription (/sub/<GNS_TOKEN>) relay groups must NEVER contain
 *    free-pool nodes. All first-hop relays come strictly from the private
 *    airport feed.
 * 2. The free subscription (/free/<GNS_FREE_TOKEN>) must back its own relay
 *    group with screened free nodes, attach the screened standard residential
 *    exits when available, and NEVER include premium residential exits.
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const dataDir = path.join(root, 'data');

const RELAY_GROUP = '中转-测速';
const PREMIUM_RELAY_GROUP = '中转-测速-高级';
const FREE_RELAY_GROUP = '免费节点-中转';
const errors = [];

function isFreeNodeName(name) {
  const value = String(name || '');
  return value.startsWith('中转-免费-') || value.startsWith('免费-');
}

function readYaml(file) {
  if (!fs.existsSync(file)) {
    errors.push(`missing artifact: ${path.relative(root, file)}`);
    return null;
  }
  return yaml.load(fs.readFileSync(file, 'utf8'));
}

function readJson(file, { optional = false } = {}) {
  if (!fs.existsSync(file)) {
    if (!optional) errors.push(`missing artifact: ${path.relative(root, file)}`);
    return null;
  }
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

const freeYaml = readYaml(path.join(dataDir, 'generated-free.yaml'));
const freeStatus = readJson(path.join(dataDir, 'generated-free-status.json'));
const residentialYaml = readYaml(path.join(dataDir, 'generated-probed.yaml'));
const residentialSingBox = readJson(path.join(dataDir, 'generated-probed.singbox.json'));
const standardHandoff = readJson(path.join(dataDir, 'residential-standard-exits.json'), { optional: true });

if (freeStatus && !freeStatus.ok) {
  errors.push(`free pool status is not ok: ${freeStatus.error || 'unknown error'}`);
}
const minPublish = Number(process.env.SWCC_CLOUD_MIN_PUBLISH || 80);
if (freeStatus && (freeStatus.published < minPublish || freeStatus.published > 100)) {
  errors.push(`free pool requires ${minPublish}-100 published nodes (published=${freeStatus.published})`);
}
const cn = freeStatus?.cn_full_probe;
if (!cn || cn.candidates !== freeStatus.probed || cn.checked !== cn.candidates || cn.missing !== 0) {
  errors.push('free pool requires complete mainland device verification for every candidate');
}
if (cn && cn.passed < freeStatus.published) {
  errors.push('free pool published more nodes than the mainland device verification passed');
}

const premiumExitNames = new Set();

if (residentialYaml) {
  const proxyNames = new Set((residentialYaml.proxies || []).map((proxy) => proxy?.name));
  for (const proxy of residentialYaml.proxies || []) {
    if (proxy?.['dialer-proxy'] === PREMIUM_RELAY_GROUP && proxy?.name) {
      premiumExitNames.add(proxy.name);
    }
  }
  for (const groupName of [RELAY_GROUP, PREMIUM_RELAY_GROUP]) {
    const group = (residentialYaml['proxy-groups'] || []).find((item) => item?.name === groupName);
    if (!group) {
      if (groupName === RELAY_GROUP) {
        errors.push(`relay group '${groupName}' is missing from the mihomo subscription`);
      }
      continue;
    }
    const members = group.proxies || [];
    if (members.length === 0) {
      errors.push(`relay group '${groupName}' has no member`);
    }
    const leaked = members.filter(isFreeNodeName);
    if (leaked.length > 0) {
      errors.push(
        `main subscription relay group '${groupName}' leaked ${leaked.length} free node(s): `
        + leaked.slice(0, 5).join(', ')
      );
    }
    const dangling = members.filter((name) => !proxyNames.has(name));
    if (dangling.length > 0) {
      errors.push(`relay group '${groupName}' references undefined proxy: ${dangling.slice(0, 5).join(', ')}`);
    }
    console.log(JSON.stringify({
      main_relay_group: { name: groupName, members: members.length, free_leaked: leaked.length },
    }));
  }
}

if (residentialSingBox) {
  const tags = new Set((residentialSingBox.outbounds || []).map((item) => item?.tag));
  for (const groupTag of [RELAY_GROUP, PREMIUM_RELAY_GROUP]) {
    const outbound = (residentialSingBox.outbounds || []).find((item) => item?.tag === groupTag);
    if (!outbound) {
      if (groupTag === RELAY_GROUP) {
        errors.push(`relay group '${groupTag}' is missing from the sing-box subscription`);
      }
      continue;
    }
    const members = outbound.outbounds || [];
    if (members.length === 0) {
      errors.push(`sing-box relay group '${groupTag}' has no member`);
    }
    const leaked = members.filter(isFreeNodeName);
    if (leaked.length > 0) {
      errors.push(
        `sing-box main relay group '${groupTag}' leaked ${leaked.length} free node(s): `
        + leaked.slice(0, 5).join(', ')
      );
    }
    const dangling = members.filter((tag) => !tags.has(tag));
    if (dangling.length > 0) {
      errors.push(`sing-box relay group '${groupTag}' references undefined outbound: ${dangling.slice(0, 5).join(', ')}`);
    }
    console.log(JSON.stringify({
      singbox_main_relay_group: { name: groupTag, members: members.length, free_leaked: leaked.length },
    }));
  }
}

if (freeYaml) {
  const freeProxies = freeYaml.proxies || [];
  const freeProxyMap = new Map(freeProxies.map((proxy) => [proxy?.name, proxy]));
  const freeRelay = (freeYaml['proxy-groups'] || []).find((group) => group?.name === FREE_RELAY_GROUP);
  if (!freeRelay) {
    errors.push(`free subscription is missing relay group '${FREE_RELAY_GROUP}'`);
  } else {
    const members = freeRelay.proxies || [];
    if (members.length < minPublish || members.length > 100 || new Set(members).size !== members.length) {
      errors.push(`free relay group '${FREE_RELAY_GROUP}' requires ${minPublish}-100 unique members`);
    }
    const nonFree = members.filter((name) => !String(name).startsWith('免费-'));
    if (nonFree.length > 0) {
      errors.push(`free relay group '${FREE_RELAY_GROUP}' contains non-free member(s): ${nonFree.slice(0, 5).join(', ')}`);
    }
    const dangling = members.filter((name) => !freeProxyMap.has(name));
    if (dangling.length > 0) {
      errors.push(`free relay group references undefined proxy: ${dangling.slice(0, 5).join(', ')}`);
    }
  }

  // Premium exits must never appear in the free subscription.
  const leakedPremium = freeProxies
    .map((proxy) => proxy?.name)
    .filter((name) => premiumExitNames.has(name));
  if (leakedPremium.length > 0) {
    errors.push(`free subscription leaked premium exit(s): ${leakedPremium.join(', ')}`);
  }

  // When standard exits were exported, verify they are attached via FREE_RELAY_GROUP.
  // The expected inventory is the complete configured standard tier, not a
  // hardcoded snapshot count: the handoff must carry every configured exit.
  const expectedStandard = Array.isArray(standardHandoff?.exits) ? standardHandoff.exits : [];
  const residentialConfig = loadResidentialConfig(
    path.join(root, 'config/residential.json'),
    process.env.GNS_RESIDENTIAL_JSON || ''
  );
  const configuredStandard = (residentialConfig?.exits || []).filter((exit) => exit.tier === 'standard');
  const handoffIds = new Set(expectedStandard.map((exit) => exit?.id));
  const missingStandard = configuredStandard.filter((exit) => !handoffIds.has(exit.id));
  if (configuredStandard.length === 0 || expectedStandard.length !== configuredStandard.length || missingStandard.length > 0) {
    errors.push(`expected the complete standard residential inventory: handoff ${expectedStandard.length} vs configured ${configuredStandard.length}, missing ${missingStandard.length}`);
  }
  for (const exit of expectedStandard) {
    const expectedName = `家宽-${exit.id}`;
    const proxy = freeProxyMap.get(expectedName);
    if (!proxy) {
      errors.push(`free subscription is missing standard exit '${expectedName}'`);
    } else if (proxy['dialer-proxy'] !== FREE_RELAY_GROUP) {
      errors.push(`free subscription exit '${expectedName}' dials '${proxy['dialer-proxy']}' instead of '${FREE_RELAY_GROUP}'`);
    }
  }
  console.log(JSON.stringify({
    free_subscription: {
      proxies: freeProxies.length,
      standard_exits_attached: expectedStandard.length,
      premium_leaked: leakedPremium.length,
    },
  }));
}

if (errors.length > 0) {
  for (const message of errors) console.error(`::error::${message}`);
  process.exit(1);
}

console.log(JSON.stringify({ artifacts: 'ok' }));
