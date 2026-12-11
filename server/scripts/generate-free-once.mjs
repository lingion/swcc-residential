import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

import { ConfigValidator } from '../src/validator.mjs';
import { requireFinalCloudPass } from '../src/cloud_probe_runtime.mjs';
import { openOfflineIpIntel } from '../src/ip_intel.mjs';
import { mergeFreePoolCnProbes } from '../src/cn_full_probe.mjs';
import {
  loadResidentialConfig,
} from '../src/residential.mjs';
import {
  buildFreePoolConfig,
  enrichFreePoolProbes,
  loadFreePoolConfig,
  summarizeFreePool,
} from '../src/free_pool.mjs';


const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const dataDir = path.join(root, 'data');
const edgeDir = path.join(root, 'edge-worker');
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(edgeDir, { recursive: true });

const mihomoBin = process.env.MIHOMO_BIN || path.join(root, 'bin/mihomo');
const freePool = loadFreePoolConfig(
  path.join(root, 'config/free-pool.json'),
  process.env.GNS_FREE_POOL_JSON || ''
);

let freeYaml = '';
let freeStatus = {
  ok: false,
  generated_at: new Date().toISOString(),
  enabled: Boolean(freePool?.enabled),
  published: 0,
  error: 'free pool generation did not run',
};
let failure = null;

if (!freePool) {
  failure = new Error('Free node pool is not configured');
} else {
  let intel = null;
  try {
    if (!process.env.RESIDENTIAL_OPENASN_MMDB
      || !process.env.RESIDENTIAL_ANONYMOUS_MMDB
      || !process.env.RESIDENTIAL_MERGED_MMDB) {
      throw new Error('Offline IP intelligence databases are required');
    }
    intel = await openOfflineIpIntel({
      openAsnPath: process.env.RESIDENTIAL_OPENASN_MMDB,
      anonymousPath: process.env.RESIDENTIAL_ANONYMOUS_MMDB,
      mergedPath: process.env.RESIDENTIAL_MERGED_MMDB,
    });

    console.log(`[free-pool] loading mainland verification for all candidates...`);
    const candidateArtifact = JSON.parse(fs.readFileSync(process.env.GNS_FREE_CANDIDATES_JSON || '', 'utf8'));
    const verification = JSON.parse(fs.readFileSync(process.env.GNS_FREE_CN_RESULTS_JSON || '', 'utf8'));
    const minPublish = Number(process.env.SWCC_CLOUD_MIN_PUBLISH || 80);
    requireFinalCloudPass(verification, candidateArtifact.candidates, minPublish);
    const { probes: verifiedProbes, summary: cnFullSummary } = mergeFreePoolCnProbes(candidateArtifact.candidates, verification);
    const enriched = await enrichFreePoolProbes(verifiedProbes, intel);
    const selected = enriched;
    if (selected.length < minPublish || selected.length > 100 || new Set(selected.map((item) => item.meta.fingerprint)).size !== selected.length) {
      throw new Error(`The ${minPublish}-100 cloud-verified identities must be preserved`);
    }
    const summary = summarizeFreePool(freePool, candidateArtifact.candidates, enriched, selected);
    summary.cn_full_probe = cnFullSummary;
    console.log(`[free-pool] ${JSON.stringify({ ...summary, top: undefined })}`);

    if (selected.length === 0) {
      throw new Error('Free node pool produced no publishable node');
    }

    // Attach screened standard-tier residential exits (never premium exits).
    // Prefer the handoff written by generate-once.mjs in the same CI run; fall
    // back to probing standard exits directly if run standalone.
    let standardExits = [];
    const handoffPath = path.join(dataDir, 'residential-standard-exits.json');
    if (fs.existsSync(handoffPath)) {
      try {
        const handoff = JSON.parse(fs.readFileSync(handoffPath, 'utf8'));
        if (Array.isArray(handoff?.exits)) {
          standardExits = handoff.exits.filter((exit) => exit?.tier === 'standard');
        }
      } catch (err) {
        console.warn(`[free-pool] failed to read residential standard exits handoff: ${err.message}`);
      }
    } else {
      throw new Error('The complete standard residential exit handoff is required');
    }
    const residentialConfig = loadResidentialConfig(
      path.join(root, 'config/residential.json'),
      process.env.GNS_RESIDENTIAL_JSON || ''
    );
    const configuredStandard = (residentialConfig?.exits || []).filter((exit) => exit.tier === 'standard');
    const handoffIds = new Set(standardExits.map((exit) => exit.id));
    if (configuredStandard.length === 0 || standardExits.length !== configuredStandard.length
      || configuredStandard.some((exit) => !handoffIds.has(exit.id))) {
      throw new Error(`The complete standard residential inventory is required: handoff ${standardExits.length} vs configured ${configuredStandard.length}`);
    }
    summary.residential_standard_exits = standardExits.map((exit) => exit.id);

    const freeConfig = buildFreePoolConfig(selected, { standardExits });
    const structureErrors = ConfigValidator.validateStructure(freeConfig);
    if (structureErrors.length > 0) {
      throw new Error(`Free pool structure validation failed: ${structureErrors.join('; ')}`);
    }
    freeYaml = yaml.dump(freeConfig, { lineWidth: -1, noRefs: true, sortKeys: false });
    const nativeValidation = await ConfigValidator.validateWithMihomo(
      freeYaml,
      mihomoBin,
      path.join(dataDir, 'mihomo-geodata')
    );
    if (!nativeValidation.ok) {
      throw new Error(`Free pool Mihomo native validation failed: ${nativeValidation.error}`);
    }
    freeStatus = {
      ok: true,
      generated_at: new Date().toISOString(),
      ...summary,
    };
    console.log(`[free-pool] published ${selected.length} nodes across ${summary.region_count} regions`);
  } catch (err) {
    failure = err;
    freeStatus = {
      ok: false,
      generated_at: new Date().toISOString(),
      enabled: Boolean(freePool.enabled),
      published: 0,
      error: err.message,
    };
  } finally {
    await intel?.close();
  }
}

// The artifact is always written so the Worker bundle never imports a missing
// module. Only a successful run carries a real profile; a failed run
// publishes an empty subscription instead of a stale one.
if (freeStatus.ok) {
  fs.writeFileSync(path.join(dataDir, 'generated-free.yaml'), freeYaml, 'utf8');
  fs.writeFileSync(path.join(dataDir, 'generated-free-status.json'), JSON.stringify(freeStatus, null, 2), 'utf8');
  console.log(JSON.stringify({ free_pool: { ok: true, published: freeStatus.published } }));
} else {
  console.log(JSON.stringify({ free_pool: { ok: false, error: freeStatus.error } }));
  console.error(`::error::Free node pool generation failed: ${failure?.message || 'unknown error'}`);
}

const generatedFreeModule = 'export const generatedFreeYaml = ' + JSON.stringify(freeYaml) + ';\n'
  + 'export const generatedFreeStatus = ' + JSON.stringify(freeStatus, null, 2) + ';\n';
fs.writeFileSync(path.join(edgeDir, 'generated-free.mjs'), generatedFreeModule, 'utf8');

if (failure) process.exit(1);
