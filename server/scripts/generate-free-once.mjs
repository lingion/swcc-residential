import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

import { ConfigValidator } from '../src/validator.mjs';
import { openOfflineIpIntel } from '../src/ip_intel.mjs';
import { probeFreePoolChinaReachability } from '../src/cn_probe.mjs';
import {
  loadResidentialConfig,
  probeResidentialExits,
  selectEligibleStandardExits,
} from '../src/residential.mjs';
import {
  buildFreePoolConfig,
  collectFreePoolCandidates,
  fillFreePool,
  loadFreePoolConfig,
  probeFreePool,
  screenFreePool,
  selectFreePoolPublishable,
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

    console.log(`[free-pool] collecting candidates (pool target ${freePool.poolSize})...`);
    const { candidates, perSource, errors } = await collectFreePoolCandidates(freePool);
    for (const err of errors) {
      console.error(`[free-pool] source ${err.source} failed: ${err.error}`);
    }
    console.log(`[free-pool] candidates=${candidates.length} perSource=${JSON.stringify(perSource)}`);

    const screened = await screenFreePool(freePool, candidates, {
      mihomoBin,
      log: (message) => console.log(message),
    });
    const alive = screened.filter((entry) => entry.alive).length;
    console.log(`[free-pool] health screen: ${alive}/${screened.length} alive`);

    const pool = fillFreePool(screened, freePool);
    console.log(`[free-pool] pool filled with ${pool.length} live candidates`);

    const probes = await probeFreePool(freePool, pool, {
      mihomoBin,
      intel,
      log: (message) => console.log(message),
    });

    const cnResult = await probeFreePoolChinaReachability(probes, {
      enabled: freePool.cnProbeEnabled,
      probeCount: freePool.cnProbeCount,
      concurrency: freePool.cnConcurrency,
      maxEndpoints: freePool.cnMaxEndpoints,
      apiToken: process.env.GLOBALPING_API_TOKEN || '',
      log: (message) => console.log(message),
    });

    const selected = selectFreePoolPublishable(cnResult.probes, freePool.publishSize, freePool);
    const summary = summarizeFreePool(freePool, pool, cnResult.probes, selected);
    summary.screened = screened.length;
    summary.alive = alive;
    summary.cn_probe = cnResult.summary;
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
      const residential = loadResidentialConfig(
        path.join(root, 'config/residential.json'),
        process.env.GNS_RESIDENTIAL_JSON || ''
      );
      if (residential) {
        const standardOnly = {
          ...residential,
          exits: residential.exits.filter((exit) => exit.tier === 'standard'),
        };
        if (standardOnly.exits.length > 0) {
          const resProbes = await probeResidentialExits(standardOnly, { intel });
          standardExits = selectEligibleStandardExits(standardOnly, resProbes);
        }
      }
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
