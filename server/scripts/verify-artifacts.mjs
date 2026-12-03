import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

/**
 * Asserts the published artifacts really carry the intended structure.
 *
 * The residential relay group is the first hop of every home exit. When the
 * free pool backs it, the group must contain only free relay members. A
 * silent fallback to the airport feed must fail the deployment instead of
 * publishing a configuration that looks healthy but is not.
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const dataDir = path.join(root, 'data');

const RELAY_GROUP = '中转-测速';
const RELAY_PREFIX = '中转-免费-';
const errors = [];

function readYaml(file) {
  if (!fs.existsSync(file)) {
    errors.push(`missing artifact: ${path.relative(root, file)}`);
    return null;
  }
  return yaml.load(fs.readFileSync(file, 'utf8'));
}

function readJson(file) {
  if (!fs.existsSync(file)) {
    errors.push(`missing artifact: ${path.relative(root, file)}`);
    return null;
  }
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

const freeYaml = readYaml(path.join(dataDir, 'generated-free.yaml'));
const freeStatus = readJson(path.join(dataDir, 'generated-free-status.json'));
const residentialYaml = readYaml(path.join(dataDir, 'generated-probed.yaml'));
const residentialSingBox = readJson(path.join(dataDir, 'generated-probed.singbox.json'));

if (freeStatus && !freeStatus.ok) {
  errors.push(`free pool status is not ok: ${freeStatus.error || 'unknown error'}`);
}
if (freeStatus && freeStatus.published < 1) {
  errors.push(`free pool published no node (published=${freeStatus.published})`);
}

if (residentialYaml) {
  const group = (residentialYaml['proxy-groups'] || []).find((item) => item?.name === RELAY_GROUP);
  if (!group) {
    errors.push(`relay group '${RELAY_GROUP}' is missing from the mihomo subscription`);
  } else {
    const members = group.proxies || [];
    if (members.length === 0) {
      errors.push(`relay group '${RELAY_GROUP}' has no member`);
    }
    const foreign = members.filter((name) => !String(name).startsWith(RELAY_PREFIX));
    if (foreign.length > 0) {
      errors.push(
        `relay group '${RELAY_GROUP}' still holds ${foreign.length} non-free member(s): `
        + foreign.slice(0, 5).join(', ')
      );
    }
    const proxyNames = new Set((residentialYaml.proxies || []).map((proxy) => proxy?.name));
    const dangling = members.filter((name) => !proxyNames.has(name));
    if (dangling.length > 0) {
      errors.push(`relay group references undefined proxy: ${dangling.slice(0, 5).join(', ')}`);
    }
    console.log(JSON.stringify({
      relay_group: { members: members.length, free_members: members.length - foreign.length },
    }));
  }
}

if (residentialSingBox) {
  const outbound = (residentialSingBox.outbounds || []).find((item) => item?.tag === RELAY_GROUP);
  if (!outbound) {
    errors.push(`relay group '${RELAY_GROUP}' is missing from the sing-box subscription`);
  } else {
    const members = outbound.outbounds || [];
    if (members.length === 0) {
      errors.push(`sing-box relay group '${RELAY_GROUP}' has no member`);
    }
    const foreign = members.filter((tag) => !String(tag).startsWith(RELAY_PREFIX));
    if (foreign.length > 0) {
      errors.push(
        `sing-box relay group '${RELAY_GROUP}' still holds ${foreign.length} non-free member(s): `
        + foreign.slice(0, 5).join(', ')
      );
    }
    const tags = new Set((residentialSingBox.outbounds || []).map((item) => item?.tag));
    const dangling = members.filter((tag) => !tags.has(tag));
    if (dangling.length > 0) {
      errors.push(`sing-box relay group references undefined outbound: ${dangling.slice(0, 5).join(', ')}`);
    }
    console.log(JSON.stringify({
      singbox_relay_group: { members: members.length, free_members: members.length - foreign.length },
    }));
  }
}

if (errors.length > 0) {
  for (const message of errors) console.error(`::error::${message}`);
  process.exit(1);
}

console.log(JSON.stringify({ artifacts: 'ok' }));
