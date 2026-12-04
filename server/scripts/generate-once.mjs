import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Storage } from '../src/storage.mjs';
import { SourceFetcher } from '../src/sources.mjs';
import { Normalizer } from '../src/normalizer.mjs';
import { IpIntelligence, openOfflineIpIntel } from '../src/ip_intel.mjs';
import { ProbeRunner } from '../src/probe_runner.mjs';
import { Orchestrator } from '../src/orchestrator.mjs';
import { loadResidentialConfig, probeResidentialExits, selectEligibleStandardExits } from '../src/residential.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const settings = JSON.parse(fs.readFileSync(path.join(root, 'config/settings.json'), 'utf8'));
const rawSources = process.env.GNS_SOURCES_JSON;
if (!rawSources) {
  throw new Error('GNS_SOURCES_JSON is required; refusing to deploy with an empty or public source configuration');
}

let runtimeSources;
try {
  runtimeSources = JSON.parse(rawSources);
} catch (err) {
  throw new Error(`GNS_SOURCES_JSON is not valid JSON: ${err.message}`);
}
if (!runtimeSources || !Array.isArray(runtimeSources.sources) || runtimeSources.sources.length === 0) {
  throw new Error('GNS_SOURCES_JSON must contain at least one source; refusing to deploy an empty subscription');
}
const dataDir = path.join(root, 'data');
const binDir = path.join(root, 'bin');
fs.mkdirSync(dataDir, { recursive: true });
settings.server = {
  ...(settings.server || {}),
  external_url: process.env.GNS_EXTERNAL_URL || settings.server?.external_url || '',
  token: process.env.GNS_TOKEN || settings.server?.token,
  admin_token: process.env.GNS_ADMIN_TOKEN || settings.server?.admin_token || process.env.GNS_TOKEN || settings.server?.token,
};
settings.probe = {
  ...(settings.probe || {}),
  ai_studio_api_key: process.env.GNS_AI_STUDIO_API_KEY || '',
  antigravity_access_token: process.env.GNS_ANTIGRAVITY_TOKEN || '',
};
settings.generated_yaml_path = path.join(dataDir, 'generated-probed.yaml');
settings.generated_singbox_path = path.join(dataDir, 'generated-probed.singbox.json');
Normalizer.setHmacSecret(settings.server?.hmac_secret || settings.server?.token || 'gns-default-hmac');

const mihomoBin = process.env.MIHOMO_BIN || path.join(binDir, 'mihomo');
const singboxBin = process.env.SINGBOX_BIN || path.join(binDir, 'sing-box');
const storage = new Storage(path.join(dataDir, 'state.sqlite3'));
const fetcher = new SourceFetcher(path.join(root, 'config/sources.json'), runtimeSources);
const ipIntel = new IpIntelligence(storage, settings.cache);
const probeRunner = new ProbeRunner({ mihomoBin, ipIntel, storage, settings });
const residential = loadResidentialConfig(
  path.join(root, 'config/residential.json'),
  process.env.GNS_RESIDENTIAL_JSON || ''
);
if (residential && (!process.env.RESIDENTIAL_OPENASN_MMDB
  || !process.env.RESIDENTIAL_ANONYMOUS_MMDB
  || !process.env.RESIDENTIAL_MERGED_MMDB)) {
  throw new Error('Offline residential IP intelligence databases are required');
}
const intel = residential ? await openOfflineIpIntel({
  openAsnPath: process.env.RESIDENTIAL_OPENASN_MMDB,
  anonymousPath: process.env.RESIDENTIAL_ANONYMOUS_MMDB,
  mergedPath: process.env.RESIDENTIAL_MERGED_MMDB,
}) : null;
// The main subscription is strictly isolated from the free-node pool: its
// first-hop relay groups only ever use the private airport feed. Standard
// residential exits that pass probing are exported to a local handoff file so
// the standalone free subscription can attach them without probing twice.
let lastResidentialProbes = null;
const orchestrator = new Orchestrator({
  fetcher,
  probeRunner,
  storage,
  mihomoBin,
  singboxBin,
  geodataDir: path.join(dataDir, 'mihomo-geodata'),
  settings,
  residential,
  residentialProber: residential ? async (config) => {
    lastResidentialProbes = await probeResidentialExits(config, { intel });
    return lastResidentialProbes;
  } : undefined,
  relayPool: null,
});
const result = await orchestrator.generateSubscription({ forceRefresh: true, forceReprobe: true });
await intel?.close();
if (residential && Array.isArray(lastResidentialProbes)) {
  const standardExits = selectEligibleStandardExits(residential, lastResidentialProbes);
  fs.writeFileSync(
    path.join(dataDir, 'residential-standard-exits.json'),
    JSON.stringify({ generated_at: new Date().toISOString(), exits: standardExits }, null, 2),
    'utf8'
  );
  console.log(JSON.stringify({ exported_standard_exits: standardExits.map((exit) => exit.id) }));
}
const nodes = storage.getAllNodes().map((node) => ({
  ...node,
  gemini_details: JSON.parse(node.gemini_details_json || '{}'),
  intel_sources: JSON.parse(node.intel_sources_json || '[]'),
}));
const edgeDir = path.join(root, 'edge-worker');
fs.mkdirSync(edgeDir, { recursive: true });
const generatedModule = 'export const generatedYaml = ' + JSON.stringify(result.yaml) + ';\n'
  + 'export const generatedSingBox = ' + JSON.stringify(result.singbox) + ';\n'
  + 'export const generatedStatus = ' + JSON.stringify(result.meta, null, 2) + ';\n'
  + 'export const generatedNodes = ' + JSON.stringify(nodes, null, 2) + ';\n';
fs.writeFileSync(path.join(edgeDir, 'generated.mjs'), generatedModule, 'utf8');
console.log(JSON.stringify({ meta: result.meta, nodes: nodes.length }));
