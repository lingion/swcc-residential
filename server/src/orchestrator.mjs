import fs from 'node:fs';
import yaml from 'js-yaml';
import { Parser } from './parser.mjs';
import { Normalizer } from './normalizer.mjs';
import { GroupBuilder } from './groups.mjs';
import { SingBoxBuilder } from './singbox.mjs';
import { ConfigValidator } from './validator.mjs';
import {
  applyMihomoResidential,
  applySingBoxResidential,
  probeResidentialExits,
  summarizeResidential,
} from './residential.mjs';

/**
 * Coordinates upstream fetch, single-flight deduplication, server-side probing,
 * structural + mihomo -t validation, and atomic cache promotion with fallback.
 */
export class Orchestrator {
  constructor({
    fetcher,
    probeRunner,
    storage,
    mihomoBin,
    singboxBin = null,
    geodataDir,
    settings,
    residential = null,
    residentialProber = probeResidentialExits,
    relayPool = null,
  }) {
    this.fetcher = fetcher;
    this.probeRunner = probeRunner;
    this.storage = storage;
    this.mihomoBin = mihomoBin;
    this.singboxBin = singboxBin;
    this.geodataDir = geodataDir;
    this.settings = settings;
    this.residential = residential;
    this.residentialProber = residentialProber;
    this.relayPool = relayPool;
    this.inflight = null;
    this.lastRunStatus = {
      state: 'idle',
      last_started_at: null,
      last_finished_at: null,
      last_error: null,
      upstream_counts: {},
    };
  }

  async generateSubscription({ forceRefresh = false, forceReprobe = false } = {}) {
    const cacheKey = 'sub_probed_clash_yaml';
    const singboxCacheKey = 'sub_probed_singbox_json';
    if (!forceRefresh && !forceReprobe) {
      const cached = this.storage.getSubCache(cacheKey, false);
      if (cached) {
        // The two profiles are one artifact pair. A fresh YAML entry must
        // never be served with an expired sing-box entry (a pre-singbox
        // build leaves exactly that split state behind): regenerate instead.
        const cachedSb = this.storage.getSubCache(singboxCacheKey, false);
        if (cachedSb) {
          return { yaml: cached.value, singbox: cachedSb.value, meta: { ...cached.meta, cached: true, stale: false } };
        }
      }
    }

    if (this.inflight) {
      return await this.inflight;
    }

    this.inflight = this._runPipeline({ forceReprobe, cacheKey, singboxCacheKey }).finally(() => {
      this.inflight = null;
    });
    return await this.inflight;
  }

  async _runPipeline({ forceReprobe, cacheKey, singboxCacheKey }) {
    this.lastRunStatus.state = 'running';
    this.lastRunStatus.last_started_at = new Date().toISOString();
    this.lastRunStatus.last_error = null;

    try {
      const rawSources = await this.fetcher.fetchAll();
      if (rawSources.length === 0) {
        throw new Error('All upstream sources failed or returned empty');
      }

      const candidateMetas = [];
      const seenFp = new Set();
      const upstreamCounts = {};

      for (const src of rawSources) {
        const parsed = Parser.parse(src.data);
        let kept = 0;
        for (const rawNode of parsed) {
          const { valid, meta } = Normalizer.normalizeNode(rawNode, src.prefix, src.sourceId);
          if (valid && !seenFp.has(meta.fingerprint)) {
            seenFp.add(meta.fingerprint);
            candidateMetas.push(meta);
            kept++;
          }
        }
        upstreamCounts[src.sourceId] = kept;
      }
      this.lastRunStatus.upstream_counts = upstreamCounts;

      if (candidateMetas.length === 0) {
        throw new Error('Zero valid candidate nodes after normalization');
      }

      const probedResults = await this.probeRunner.probeAllNodes(candidateMetas, forceReprobe);
      const residentialProbes = this.residential ? await this.residentialProber(this.residential) : null;
      const residentialStatus = this.residential
        ? summarizeResidential(this.residential, residentialProbes)
        : { enabled: false };
      let config = GroupBuilder.buildFromProbedNodes(probedResults, {
        adWhitelist: this.settings.ads?.whitelist || [],
        adBlacklist: this.settings.ads?.blacklist || [],
      });
      const legacyProxyCount = config.proxies.length;
      if (this.residential) {
        config = applyMihomoResidential(config, {
          residential: this.residential,
          probes: residentialProbes,
          relayPool: this.relayPool,
        });
      }

      const structErrors = ConfigValidator.validateStructure(config);
      if (structErrors.length > 0) {
        throw new Error(`Structure audit failed: ${structErrors.join('; ')}`);
      }

      const renderedYaml = yaml.dump(config, {
        lineWidth: -1,
        noRefs: true,
        sortKeys: false,
      });

      const mihomoValidation = await ConfigValidator.validateWithMihomo(
        renderedYaml,
        this.mihomoBin,
        this.geodataDir
      );
      if (!mihomoValidation.ok) {
        throw new Error(`Mihomo native validation failed: ${mihomoValidation.error}`);
      }

      let singBoxConfig = SingBoxBuilder.buildFromProbedNodes(probedResults, {
        adWhitelist: this.settings.ads?.whitelist || [],
        adBlacklist: this.settings.ads?.blacklist || [],
      });
      if (this.residential) {
        singBoxConfig = applySingBoxResidential(singBoxConfig, {
          residential: this.residential,
          probes: residentialProbes,
          relayPool: this.relayPool,
        });
      }
      const sbStructErrors = ConfigValidator.validateSingBoxStructure(singBoxConfig);
      if (sbStructErrors.length > 0) {
        throw new Error(`Sing-box structure audit failed: ${sbStructErrors.join('; ')}`);
      }
      const renderedSingBox = JSON.stringify(singBoxConfig, null, 2);
      const singboxValidation = await ConfigValidator.validateWithSingBox(renderedSingBox, this.singboxBin);
      if (!singboxValidation.ok) {
        throw new Error(`Sing-box native validation failed: ${singboxValidation.error}`);
      }

      const countRealMembers = (groupName) => {
        const g = config['proxy-groups'].find((x) => x.name === groupName);
        return (g?.proxies || []).filter((n) => n !== 'REJECT').length;
      };

      const meta = {
        cached: false,
        stale: false,
        generated_at: new Date().toISOString(),
        total_candidates: candidateMetas.length,
        total_active_probed_nodes: legacyProxyCount,
        antigravity_strict_nodes: countRealMembers('AntiGravity-严选'),
        antigravity_any_nodes: countRealMembers('AntiGravity-非严选'),
        claude_strict_nodes: countRealMembers('Claude-严选'),
        gpt_strict_nodes: countRealMembers('GPT-严选'),
        gemini_strict_nodes: countRealMembers('Gemini-严选'),
        gemini_pass_nodes: countRealMembers('Gemini-非严选'),
        google_strict_nodes: countRealMembers('Google-严选'),
        google_any_nodes: countRealMembers('Google-非严选'),
        groups_count: config['proxy-groups'].length,
        upstream_counts: upstreamCounts,
        mihomo_validated: !mihomoValidation.skipped,
        singbox_validated: !singboxValidation.skipped,
        residential: residentialStatus,
      };

      const subTtl = this.settings.cache?.upstream_ttl_seconds || 1800;
      this.storage.setSubCache(cacheKey, renderedYaml, meta, subTtl);
      this.storage.setSubCache(singboxCacheKey, renderedSingBox, meta, subTtl);

      if (this.settings.generated_yaml_path) {
        fs.writeFileSync(this.settings.generated_yaml_path, renderedYaml, 'utf8');
      }
      if (this.settings.generated_singbox_path) {
        fs.writeFileSync(this.settings.generated_singbox_path, renderedSingBox, 'utf8');
      }

      this.lastRunStatus.state = 'idle';
      this.lastRunStatus.last_finished_at = meta.generated_at;
      return { yaml: renderedYaml, singbox: renderedSingBox, meta };
    } catch (err) {
      this.lastRunStatus.state = 'error';
      this.lastRunStatus.last_error = err.message;
      this.lastRunStatus.last_finished_at = new Date().toISOString();

      // Section 12 Degradation: Serve last-known-good subscription on failure
      const fallback = this.storage.getSubCache(cacheKey, true);
      if (fallback) {
        const fallbackSb = this.storage.getSubCache(singboxCacheKey, true);
        console.warn(`[orchestrator] Pipeline failed (${err.message}); returning stale fallback YAML.`);
        return {
          yaml: fallback.value,
          singbox: fallbackSb?.value || null,
          meta: { ...fallback.meta, cached: true, stale: true, fallback_reason: err.message },
        };
      }
      throw err;
    }
  }
}
