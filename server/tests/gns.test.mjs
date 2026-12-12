import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import yaml from 'js-yaml';

import { Parser } from '../src/parser.mjs';
import { Normalizer } from '../src/normalizer.mjs';
import { GroupBuilder } from '../src/groups.mjs';
import { SingBoxBuilder, toSingBoxOutbound } from '../src/singbox.mjs';
import { ConfigValidator } from '../src/validator.mjs';
import { Storage } from '../src/storage.mjs';
import { Orchestrator } from '../src/orchestrator.mjs';
import { createApiServer } from '../src/api.mjs';
import { evaluateNodeTiers, extractTermsCountry, extractYoutubeGl } from '../src/probe_runner.mjs';

test('Parser & Normalizer reject junk nodes and keep HMAC fingerprints stable', () => {
  const vlessUri = 'vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.cloudflare.com&pbk=PUBKEY&sid=SID123&fp=chrome&flow=xtls-rprx-vision#Test,Node:With[Chars]';
  const junkUri = 'trojan://pass@1.2.3.4:443#剩余流量：10GB';
  const payload = Buffer.from(`${vlessUri}\n${junkUri}`).toString('base64');

  const parsed = Parser.parse(payload);
  assert.equal(parsed.length, 2);

  Normalizer.setHmacSecret('test-secret-key');
  const r1 = Normalizer.normalizeNode(parsed[0], '[自建]', 'self');
  const r2 = Normalizer.normalizeNode(parsed[0], '[自建]', 'self');
  const rJunk = Normalizer.normalizeNode(parsed[1], '[A2]', 'a2');

  assert.equal(r1.valid, true);
  assert.equal(r1.meta.fingerprint, r2.meta.fingerprint);
  assert.equal(r1.meta.fingerprint.length, 16);
  assert.equal(rJunk.valid, false);
});

test('GroupBuilder & ConfigValidator enforce zero DIRECT leakage and grade rules', () => {
  const probed = [
    {
      success: true,
      egress_ip: '16.179.53.161',
      country_code: 'AU',
      city: 'Sydney',
      asn: 16509,
      facility_name: 'AWS-ap-southeast-2',
      facility_confidence: 'A',
      gemini_status: 'PASS',
      meta: { proxyDict: { name: 'au', type: 'vless', server: '16.179.53.161', port: 25843, uuid: 'u1' } },
    },
    {
      success: true,
      egress_ip: '36.227.228.165',
      country_code: 'TW',
      city: 'Taipei',
      asn: 3462,
      facility_name: 'HiNet',
      facility_confidence: 'B',
      gemini_status: 'FAIL',
      meta: { proxyDict: { name: 'tw', type: 'hysteria2', server: 'tw.example', port: 443, password: 'p1' } },
    },
    {
      success: true,
      egress_ip: '203.0.113.77',
      country_code: 'US',
      city: 'Seattle',
      asn: 64500,
      facility_name: 'EquinixFake',
      facility_confidence: 'C',
      gemini_status: 'FAIL_REGION',
      meta: { proxyDict: { name: 'us-c', type: 'trojan', server: 'us.example', port: 443, password: 'p2' } },
    },
  ];

  const cfg = GroupBuilder.buildFromProbedNodes(probed, {
    adWhitelist: ['safe.example.com'],
    adBlacklist: ['ads.example.com'],
  });

  // Zero structural errors
  const errs = ConfigValidator.validateStructure(cfg);
  assert.deepEqual(errs, []);

  // Only Grade A/B get facility groups; Grade C must NOT fabricate EquinixFake facility group
  const groupNames = cfg['proxy-groups'].map((g) => g.name);
  assert.ok(groupNames.includes('机房-AWS-ap-southeast-2'));
  assert.ok(groupNames.includes('机房-HiNet-推定'));
  assert.ok(!groupNames.some((n) => n.includes('EquinixFake')));

  // Gemini strict/non-strict groups MUST strictly contain only PASS node
  const geminiGrp = cfg['proxy-groups'].find((g) => g.name === 'Gemini');
  const geminiStrictGrp = cfg['proxy-groups'].find((g) => g.name === 'Gemini-严选');
  assert.ok(geminiGrp.proxies.includes('Gemini-严选自动'));
  assert.ok(geminiStrictGrp.proxies.includes('AU-Sydney-AWS-ap-southeast-2-161-01'));
  assert.ok(!geminiStrictGrp.proxies.some((p) => p.includes('HiNet')));
  assert.ok(!geminiGrp.proxies.includes('DIRECT'));

  const geminiAppDomains = [
    'robinfrontend-pa.googleapis.com',
    'signaler-pa.googleapis.com',
    'play-fe.googleapis.com',
    'play.googleapis.com',
    'android.googleapis.com',
    'firebaselogging.googleapis.com',
    'notifications-ueeshp-pa.googleapis.com',
    'firebaseinstallations.googleapis.com',
  ];
  for (const domain of geminiAppDomains) {
    assert.ok(cfg.rules.includes(`DOMAIN-SUFFIX,${domain},Gemini`), `${domain} must use Gemini`);
  }
  const firstAppRule = cfg.rules.indexOf('DOMAIN-SUFFIX,robinfrontend-pa.googleapis.com,Gemini');
  const fcmRule = cfg.rules.indexOf('DOMAIN-SUFFIX,firebaseinstallations.googleapis.com,Gemini');
  const broadGoogleRule = cfg.rules.indexOf('GEOSITE,google,Google');
  assert.ok(firstAppRule < broadGoogleRule, 'Gemini app domains must precede broad Google');
  assert.ok(fcmRule < broadGoogleRule, 'Gemini app domains must precede FCM and broad Google');

  // Ad whitelist precedes blacklist & GEOSITE ads
  const wlIdx = cfg.rules.indexOf('DOMAIN-SUFFIX,safe.example.com,国内直连');
  const blIdx = cfg.rules.indexOf('DOMAIN-SUFFIX,ads.example.com,广告拦截');
  const gsIdx = cfg.rules.indexOf('GEOSITE,category-ads-all,广告拦截');
  assert.ok(wlIdx >= 0 && blIdx > wlIdx && gsIdx > blIdx);

  // Injecting DIRECT into Gemini MUST trigger validator failure
  geminiGrp.proxies.push('DIRECT');
  const badErrs = ConfigValidator.validateStructure(cfg);
  assert.ok(badErrs.some((e) => e.includes('CRITICAL VIOLATION') && e.includes('Gemini')));
});

test('Empty Gemini pool defaults to REJECT rather than unverified fallback or DIRECT', () => {
  const probed = [
    {
      success: true,
      egress_ip: '203.0.113.99',
      country_code: 'HK',
      city: 'HongKong',
      asn: 64501,
      facility_name: 'Unknown',
      facility_confidence: 'D',
      gemini_status: 'FAIL_REGION',
      meta: { proxyDict: { name: 'hk', type: 'trojan', server: 'hk.example', port: 443, password: 'p' } },
    },
  ];
  const cfg = GroupBuilder.buildFromProbedNodes(probed);
  const geminiGrp = cfg['proxy-groups'].find((g) => g.name === 'Gemini');
  const agGrp = cfg['proxy-groups'].find((g) => g.name === 'AntiGravity');
  const googleGrp = cfg['proxy-groups'].find((g) => g.name === 'Google');
  assert.deepEqual(geminiGrp.proxies, ['REJECT']);
  assert.deepEqual(agGrp.proxies, ['REJECT']);
  assert.deepEqual(googleGrp.proxies, ['REJECT']);
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});

test('evaluateNodeTiers enforces strictness gradient AntiGravity > Gemini > Google and fail-closed geo', () => {
  assert.equal(extractTermsCountry('<div>Country version: <span>United States</span></div>'), 'USA');
  assert.equal(extractTermsCountry('Country version: Hong Kong'), 'HKG');
  assert.equal(extractYoutubeGl('{"INNERTUBE_CONTEXT_GL":"JP"}'), 'JPN');

  const baseCleanDetails = {
    api_supported: true,
    web_app_ok: true,
    feature_flag: true,
    oauth_reachable: true,
    antigravity_endpoints_ok: true,
    load_code_assist_status: 'SKIPPED',
    google_reachable: true,
    google_clean: true,
    geo_gemini: 'USA',
    geo_terms: 'USA',
    geo_youtube: 'USA',
    geo_search: null,
    region_blocked: false,
  };

  // 1. Perfect node -> STRICT across all three tiers
  const perfect = evaluateNodeTiers({
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: baseCleanDetails,
  });
  assert.equal(perfect.antigravity_tier, 'STRICT');
  assert.equal(perfect.gemini_tier, 'STRICT');
  assert.equal(perfect.google_tier, 'STRICT');

  // 2. Rotating multi-egress IP -> AntiGravity/Gemini drop to FALLBACK, Google stays STRICT
  const rotating = evaluateNodeTiers({
    countryCode: 'US',
    ipConsensus: true,
    ipStable: false,
    ipv6Clean: true,
    details: baseCleanDetails,
  });
  assert.equal(rotating.antigravity_tier, 'FALLBACK');
  assert.equal(rotating.gemini_tier, 'FALLBACK');
  assert.equal(rotating.google_tier, 'STRICT');

  // 3. Google CAPTCHA (/sorry/) -> AntiGravity FAIL, Gemini FALLBACK, Google FALLBACK
  const sorry = evaluateNodeTiers({
    countryCode: 'JP',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: { ...baseCleanDetails, google_clean: false, geo_gemini: 'JPN', geo_terms: 'JPN', geo_youtube: 'JPN' },
  });
  assert.equal(sorry.antigravity_tier, 'FAIL');
  assert.equal(sorry.gemini_tier, 'FALLBACK');
  assert.equal(sorry.google_tier, 'FALLBACK');

  // 4. Dirty remote IPv6 -> AntiGravity FAIL, Gemini FALLBACK
  const dirtyV6 = evaluateNodeTiers({
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: false,
    details: baseCleanDetails,
  });
  assert.equal(dirtyV6.antigravity_tier, 'FAIL');
  assert.equal(dirtyV6.gemini_tier, 'FALLBACK');

  // 5. Missing internal Google geo (fail-closed) -> AntiGravity & Gemini FAIL, Google STRICT
  const missingGeo = evaluateNodeTiers({
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: { ...baseCleanDetails, geo_gemini: null, geo_terms: null, geo_youtube: null },
  });
  assert.equal(missingGeo.antigravity_tier, 'FAIL');
  assert.equal(missingGeo.gemini_tier, 'FAIL');
  assert.equal(missingGeo.google_tier, 'STRICT');

  // 6. Send-to-China (JP IP but Google Terms says CHN) -> AntiGravity & Gemini FAIL_REGION
  const sendToCn = evaluateNodeTiers({
    countryCode: 'JP',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: { ...baseCleanDetails, geo_gemini: 'JPN', geo_terms: 'CHN', geo_youtube: 'JPN' },
  });
  assert.equal(sendToCn.antigravity_tier, 'FAIL');
  assert.equal(sendToCn.gemini_tier, 'FAIL');
  assert.equal(sendToCn.gemini_status, 'FAIL_REGION');

  // 7. loadCodeAssist returns 1008 UNSUPPORTED_LOCATION -> AntiGravity FAIL even if Gemini passes
  const lcaBlocked = evaluateNodeTiers({
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: { ...baseCleanDetails, load_code_assist_status: 'FAIL_LOCATION' },
  });
  assert.equal(lcaBlocked.antigravity_tier, 'FAIL');
  assert.equal(lcaBlocked.gemini_tier, 'STRICT');
});

test('GroupBuilder separates AntiGravity, Gemini, Google into strict & non-strict pools and orders rules properly', () => {
  const mkNode = (ip, cc, ag, gem, goo) => ({
    success: true,
    egress_ip: ip,
    country_code: cc,
    city: 'Tokyo',
    asn: 1000,
    facility_name: 'CleanDC',
    facility_confidence: 'A',
    gemini_status: gem === 'FAIL' ? 'FAIL' : 'PASS',
    antigravity_tier: ag,
    gemini_tier: gem,
    google_tier: goo,
    meta: { proxyDict: { name: ip, type: 'vless', server: ip, port: 443, uuid: 'u' } },
  });

  const cfg = GroupBuilder.buildFromProbedNodes([
    mkNode('1.1.1.1', 'JP', 'STRICT', 'STRICT', 'STRICT'),
    mkNode('1.1.1.2', 'JP', 'FALLBACK', 'FALLBACK', 'STRICT'),
    mkNode('1.1.1.3', 'SG', 'FAIL', 'FALLBACK', 'FALLBACK'),
    mkNode('1.1.1.4', 'HK', 'FAIL', 'FAIL', 'STRICT'),
    mkNode('1.1.1.5', 'HK', 'FAIL', 'FAIL', 'FAIL'),
  ]);

  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);

  const byName = (n) => cfg['proxy-groups'].find((g) => g.name === n);
  assert.equal(byName('AntiGravity-严选').proxies.length, 1);
  assert.equal(byName('AntiGravity-非严选').proxies.length, 2);
  assert.equal(byName('Gemini-严选').proxies.length, 1);
  assert.equal(byName('Gemini-非严选').proxies.length, 3);
  assert.equal(byName('Google-严选').proxies.length, 3);
  assert.equal(byName('Google-非严选').proxies.length, 4);
  // Dead Google node (1.1.1.5) must NOT enter Google-非严选
  assert.ok(!byName('Google-非严选').proxies.some((p) => p.includes('-5-')));

  // AntiGravity rule must precede Gemini rule, which must precede Google rule
  const agIdx = cfg.rules.indexOf('DOMAIN-SUFFIX,cloudaicompanion.googleapis.com,AntiGravity');
  const gemIdx = cfg.rules.indexOf('DOMAIN,gemini.google.com,Gemini');
  const gooIdx = cfg.rules.indexOf('GEOSITE,google,Google');
  assert.ok(agIdx >= 0 && gemIdx > agIdx && gooIdx > gemIdx);
});

test('Domestic, Microsoft, Apple, FCM and Claude rules are isolated and ordered before broad Google', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true,
    egress_ip: '16.179.53.161',
    country_code: 'AU',
    city: 'Sydney',
    asn: 16509,
    facility_name: 'AWS',
    facility_confidence: 'A',
    gemini_status: 'PASS',
    gemini_tier: 'STRICT',
    antigravity_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'STRICT',
    meta: { proxyDict: { name: 'au', type: 'vless', server: '16.179.53.161', port: 443, uuid: 'u' } },
  }]);

  const names = new Set(cfg['proxy-groups'].map((g) => g.name));
  for (const name of ['国内直连', '微软', 'Apple', 'FCM', 'Claude', 'Claude-严选', 'Claude-非严选']) {
    assert.ok(names.has(name), `missing group ${name}`);
  }

  const index = (rule) => cfg.rules.indexOf(rule);
  const domestic = index('GEOSITE,cn,国内直连');
  const microsoft = index('GEOSITE,microsoft,微软');
  const apple = index('GEOSITE,apple,Apple');
  const fcm = index('DOMAIN-SUFFIX,fcm.googleapis.com,FCM');
  const claude = index('DOMAIN,api.anthropic.com,Claude');
  const google = index('GEOSITE,google,Google');

  assert.ok(domestic >= 0);
  assert.ok(domestic >= 0);
  assert.ok(claude > domestic && microsoft > domestic && apple > domestic && fcm > domestic);
  assert.ok(google > claude && google > microsoft && google > apple && google > fcm);
  assert.ok(index('GEOIP,CN,国内直连') > google);
  assert.equal(cfg['proxy-groups'].find((g) => g.name === 'Claude-严选').proxies.length, 1);
  // The only node here is Claude STRICT, so the non-strict pool is empty and
  // must fail closed to REJECT rather than leak unverified nodes.
  assert.deepEqual(cfg['proxy-groups'].find((g) => g.name === 'Claude-非严选').proxies, ['REJECT']);
  assert.deepEqual(cfg['proxy-groups'].find((g) => g.name === 'Claude').proxies, ['Claude-严选自动', 'Claude-严选故障转移', 'Claude-严选', 'Claude-非严选', '节点选择', '自动选择']);
  assert.equal(cfg['proxy-groups'].find((g) => g.name === 'FCM').proxies[0], '国内直连');
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});

test('Claude top-level group falls back to general selection when Claude strict pool is empty', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true,
    egress_ip: '16.179.53.161',
    country_code: 'AU',
    city: 'Sydney',
    asn: 16509,
    facility_name: 'AWS',
    facility_confidence: 'A',
    gemini_status: 'PASS',
    gemini_tier: 'STRICT',
    antigravity_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'FAIL',
    meta: { proxyDict: { name: 'au', type: 'vless', server: '16.179.53.161', port: 443, uuid: 'u' } },
  }]);
  assert.deepEqual(cfg['proxy-groups'].find((g) => g.name === 'Claude').proxies, ['节点选择', '自动选择', 'Claude-严选自动', 'Claude-严选', 'Claude-非严选']);
  assert.deepEqual(cfg['proxy-groups'].find((g) => g.name === 'Claude-非严选').proxies, ['AU-Sydney-AWS-161-01']);
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});

test('Claude tier is fail-closed and independent from Gemini tier', () => {
  const base = {
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: {
      google_reachable: true,
      google_clean: true,
      api_supported: true,
      web_app_ok: true,
      feature_flag: true,
      oauth_reachable: true,
      antigravity_endpoints_ok: true,
      geo_gemini: 'USA',
      geo_terms: 'USA',
      geo_youtube: 'USA',
      claude_api_ok: true,
      claude_web_ok: true,
      claude_platform_ok: true,
      claude_sso_ok: true,
      load_code_assist_status: 'SKIPPED',
    },
  };
  assert.equal(evaluateNodeTiers(base).claude_tier, 'STRICT');
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, claude_platform_ok: false } }).claude_tier, 'FAIL');
  assert.equal(evaluateNodeTiers({ ...base, countryCode: 'CN' }).claude_tier, 'FAIL');
});

test('GPT tier is fail-closed across all 5 endpoints and blocked regions', () => {
  const base = {
    countryCode: 'US',
    ipConsensus: true,
    ipStable: true,
    ipv6Clean: true,
    details: {
      google_reachable: true,
      google_clean: true,
      api_supported: true,
      web_app_ok: true,
      feature_flag: true,
      oauth_reachable: true,
      antigravity_endpoints_ok: true,
      geo_gemini: 'USA',
      geo_terms: 'USA',
      geo_youtube: 'USA',
      gpt_web_ok: true,
      gpt_backend_ok: true,
      gpt_api_ok: true,
      gpt_auth_ok: true,
      gpt_mobile_ok: true,
      gpt_region_blocked: false,
      load_code_assist_status: 'SKIPPED',
    },
  };
  assert.equal(evaluateNodeTiers(base).gpt_tier, 'STRICT');
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, gpt_backend_ok: false } }).gpt_tier, 'FAIL');
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, gpt_mobile_ok: false } }).gpt_tier, 'FAIL');
  // A mobile 403 that is specifically a datacenter-ASN refusal is not a
  // region or reachability problem for the web/API product.
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, gpt_mobile_ok: false, gpt_dc_rejected: true } }).gpt_tier, 'STRICT');
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, gpt_dc_rejected: true } }).gpt_dc_rejected, undefined);
  assert.equal(evaluateNodeTiers({ ...base, details: { ...base.details, gpt_region_blocked: true } }).gpt_tier, 'FAIL');
  assert.equal(evaluateNodeTiers({ ...base, countryCode: 'HK' }).gpt_tier, 'FAIL');
});

test('GPT group uses strict pool when available and falls back when empty', () => {
  const mk = (ip, cc, gptTier) => ({
    success: true,
    egress_ip: ip,
    country_code: cc,
    city: 'Singapore',
    asn: 14061,
    facility_name: 'DigitalOcean',
    facility_confidence: 'A',
    gemini_status: 'PASS',
    gemini_tier: 'STRICT',
    antigravity_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'FAIL',
    gpt_tier: gptTier,
    meta: { proxyDict: { name: ip, type: 'hysteria2', server: ip, port: 443, password: 'p' } },
  });

  const cfgWithStrict = GroupBuilder.buildFromProbedNodes([
    mk('1.2.3.4', 'SG', 'STRICT'),
    mk('5.6.7.8', 'DE', 'FAIL'),
  ]);
  assert.deepEqual(ConfigValidator.validateStructure(cfgWithStrict), []);
  assert.deepEqual(cfgWithStrict['proxy-groups'].find((g) => g.name === 'GPT').proxies, ['GPT-严选自动', 'GPT-严选故障转移', 'GPT-严选', 'GPT-非严选', '节点选择', '自动选择']);
  assert.equal(cfgWithStrict['proxy-groups'].find((g) => g.name === 'GPT-严选').proxies.length, 1);
  assert.ok(cfgWithStrict['proxy-groups'].find((g) => g.name === 'GPT-严选').proxies[0].startsWith('SG-'));
  // DE node is in a served region but not strict -> non-strict pool.
  assert.deepEqual(cfgWithStrict['proxy-groups'].find((g) => g.name === 'GPT-非严选').proxies, ['DE-Singapore-DigitalOcean-8-01']);

  const domesticIdx = cfgWithStrict.rules.indexOf('GEOSITE,cn,国内直连');
  const gptIdx = cfgWithStrict.rules.indexOf('DOMAIN-SUFFIX,openai.com,GPT');
  const googleIdx = cfgWithStrict.rules.indexOf('GEOSITE,google,Google');
  assert.ok(gptIdx > domesticIdx && googleIdx > gptIdx);
  assert.ok(cfgWithStrict.rules.includes('GEOSITE,openai,GPT'));
  assert.ok(cfgWithStrict.rules.includes('DOMAIN-SUFFIX,chatgpt.com,GPT'));

  const cfgEmpty = GroupBuilder.buildFromProbedNodes([mk('5.6.7.8', 'DE', 'FAIL')]);
  assert.deepEqual(ConfigValidator.validateStructure(cfgEmpty), []);
  assert.deepEqual(cfgEmpty['proxy-groups'].find((g) => g.name === 'GPT').proxies, ['节点选择', '自动选择', 'GPT-严选自动', 'GPT-严选', 'GPT-非严选']);
  assert.deepEqual(cfgEmpty['proxy-groups'].find((g) => g.name === 'GPT-严选').proxies, ['REJECT']);
});

test('Generated config exposes transparent proxy ports and domain sniffer for mobile TPROXY', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true,
    egress_ip: '1.2.3.4',
    country_code: 'SG',
    city: 'Singapore',
    asn: 14061,
    facility_name: 'DigitalOcean',
    facility_confidence: 'A',
    gemini_status: 'PASS',
    gemini_tier: 'STRICT',
    antigravity_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'STRICT',
    gpt_tier: 'STRICT',
    meta: { proxyDict: { name: 'sg', type: 'hysteria2', server: '1.2.3.4', port: 443, password: 'p' } },
  }]);

  assert.equal(cfg['redir-port'], 7892);
  assert.equal(cfg['tproxy-port'], 7893);
  assert.equal(cfg['dns'].listen, '0.0.0.0:1053');
  assert.equal(cfg['external-controller'], '127.0.0.1:9090');
  assert.equal(cfg.sniffer.enable, true);
  assert.equal(cfg.sniffer['parse-pure-ip'], true);
  assert.deepEqual(cfg.sniffer.sniff.TLS.ports, [443, 8443]);
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});


test('All url-test and fallback groups are eager (lazy: false) so background health checks run without UI interaction', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true,
    egress_ip: '1.2.3.4',
    country_code: 'SG',
    city: 'Singapore',
    asn: 14061,
    facility_name: 'DigitalOcean',
    facility_confidence: 'A',
    gemini_status: 'PASS',
    gemini_tier: 'STRICT',
    antigravity_tier: 'STRICT',
    google_tier: 'STRICT',
    claude_tier: 'STRICT',
    gpt_tier: 'STRICT',
    meta: { proxyDict: { name: 'sg', type: 'hysteria2', server: '1.2.3.4', port: 443, password: 'p' } },
  }]);
  const timed = cfg['proxy-groups'].filter((g) => g.type === 'url-test' || g.type === 'fallback');
  assert.ok(timed.length > 0);
  for (const g of timed) {
    assert.equal(g.lazy, false, `group ${g.name} must set lazy: false`);
  }
});


test('DNS uses fake-ip with remote DoH and respect-rules; mainland domains resolve to real IPs', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true, egress_ip: '1.2.3.4', country_code: 'SG', city: 'Singapore', asn: 14061,
    facility_name: 'DigitalOcean', facility_confidence: 'A', gemini_status: 'PASS',
    gemini_tier: 'STRICT', antigravity_tier: 'STRICT', google_tier: 'STRICT', claude_tier: 'STRICT', gpt_tier: 'STRICT',
    meta: { proxyDict: { name: 'sg', type: 'hysteria2', server: '1.2.3.4', port: 443, password: 'p' } },
  }]);
  assert.equal(cfg.dns['enhanced-mode'], 'fake-ip');
  assert.equal(cfg.dns['fake-ip-filter'][0], 'geosite:cn');
  assert.equal(cfg.dns['fake-ip-filter-mode'], 'blacklist');
  // Foreign names must go through DoH (domestic UDP resolvers answer poisoned).
  assert.ok(cfg.dns.nameserver.every((u) => u.startsWith('https://')), 'nameserver must be DoH only');
  // No domestic resolver in the foreign-name pool: mihomo races nameservers and
  // the fastest (domestic, poisoned) answer would win for blocked domains.
  assert.ok(!cfg.dns.nameserver.some((u) => /doh\.pub|223\.5\.5\.5|119\.29\.29\.29/.test(u)), 'nameserver must not contain domestic resolvers');
  // Domestic hosts still resolve domestically via direct-nameserver.
  assert.ok(cfg.dns['direct-nameserver'].some((u) => /doh\.pub|223\.5\.5\.5/.test(u)));
  assert.equal(cfg.dns['respect-rules'], true);
  // respect-rules requires proxy-server-nameserver to resolve node hosts outside the rules.
  assert.ok(Array.isArray(cfg.dns['proxy-server-nameserver']) && cfg.dns['proxy-server-nameserver'].length > 0);
  // DNS listener binds all interfaces for the iptables DNS hijack on Android.
  assert.equal(cfg.dns.listen, '0.0.0.0:1053');
  // Selection persists across restarts.
  assert.equal(cfg.profile['store-selected'], true);
  assert.equal(cfg.profile['store-fake-ip'], true);
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});

test('GPT and Claude auto/fallback groups health-check the vendor API with expected-status 401', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true, egress_ip: '1.2.3.4', country_code: 'US', city: 'SantaClara', asn: 14061,
    facility_name: 'DigitalOcean', facility_confidence: 'A', gemini_status: 'PASS',
    gemini_tier: 'STRICT', antigravity_tier: 'STRICT', google_tier: 'STRICT', claude_tier: 'STRICT', gpt_tier: 'STRICT',
    meta: { proxyDict: { name: 'us', type: 'hysteria2', server: '1.2.3.4', port: 443, password: 'p' } },
  }]);
  const byName = Object.fromEntries(cfg['proxy-groups'].map((g) => [g.name, g]));
  // api.openai.com/v1/models -> 401 from a reachable, unblocked egress; RST from a blocked one.
  for (const n of ['GPT-严选自动', 'GPT-严选故障转移']) {
    assert.equal(byName[n].url, 'https://api.openai.com/v1/models', n);
    assert.equal(byName[n]['expected-status'], '401', n);
  }
  for (const n of ['Claude-严选自动', 'Claude-严选故障转移']) {
    assert.equal(byName[n].url, 'https://api.anthropic.com/v1/models', n);
    assert.equal(byName[n]['expected-status'], '401', n);
  }
  // Every url-test/fallback group, including neutral ones, must use an HTTPS
  // endpoint that answers HEAD (gstatic 204), never cp.cloudflare.com over HTTP.
  for (const g of cfg['proxy-groups']) {
    if (g.type === 'url-test' || g.type === 'fallback') {
      assert.ok(g.url.startsWith('https://'), `${g.name} url must be https`);
      assert.equal(g.lazy, false, `${g.name} lazy`);
    }
  }
  assert.equal(byName['Gemini-严选自动'].url, 'https://www.gstatic.com/generate_204');
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
});

test('GPT top-level group defaults to strict-auto so failover happens without manual switching', () => {
  const cfg = GroupBuilder.buildFromProbedNodes([{
    success: true, egress_ip: '1.2.3.4', country_code: 'US', city: 'SantaClara', asn: 14061,
    facility_name: 'DigitalOcean', facility_confidence: 'A', gemini_status: 'PASS',
    gemini_tier: 'STRICT', antigravity_tier: 'STRICT', google_tier: 'STRICT', claude_tier: 'STRICT', gpt_tier: 'STRICT',
    meta: { proxyDict: { name: 'us', type: 'hysteria2', server: '1.2.3.4', port: 443, password: 'p' } },
  }]);
  const byName = Object.fromEntries(cfg['proxy-groups'].map((g) => [g.name, g]));
  for (const svc of ['GPT', 'Claude']) {
    const top = byName[svc].proxies;
    assert.equal(top[0], `${svc}-严选自动`, `${svc} must default to strict-auto`);
    assert.equal(top[1], `${svc}-严选故障转移`, `${svc} must offer strict-fallback second`);
    assert.ok(top.includes(`${svc}-严选`), `${svc} must keep manual strict as override`);
  }
  // Empty strict pool must still expose the auto group (REJECT-backed) but keep general groups usable.
  const cfgEmpty = GroupBuilder.buildFromProbedNodes([{
    success: true, egress_ip: '5.6.7.8', country_code: 'DE', city: 'Berlin', asn: 14061,
    facility_name: 'DigitalOcean', facility_confidence: 'A', gemini_status: 'PASS',
    gemini_tier: 'STRICT', antigravity_tier: 'STRICT', google_tier: 'STRICT', claude_tier: 'FAIL', gpt_tier: 'FAIL',
    meta: { proxyDict: { name: 'de', type: 'hysteria2', server: '5.6.7.8', port: 443, password: 'p' } },
  }]);
  const emptyTop = Object.fromEntries(cfgEmpty['proxy-groups'].map((g) => [g.name, g]))['GPT'].proxies;
  assert.equal(emptyTop[0], '节点选择');
  assert.ok(emptyTop.includes('GPT-严选自动'));
  assert.deepEqual(ConfigValidator.validateStructure(cfg), []);
  assert.deepEqual(ConfigValidator.validateStructure(cfgEmpty), []);
});

test('SingBoxBuilder aligns protocols, 3-layer groups, fail-closed pools, and 1.12+ DNS/route schema', () => {
  const probed = [
    {
      success: true,
      egress_ip: '16.179.53.161',
      country_code: 'AU',
      city: 'Sydney',
      asn: 16509,
      facility_name: 'AWS-ap-southeast-2',
      facility_confidence: 'A',
      gemini_status: 'PASS',
      antigravity_tier: 'STRICT',
      gemini_tier: 'STRICT',
      google_tier: 'STRICT',
      claude_tier: 'STRICT',
      gpt_tier: 'STRICT',
      meta: {
        proxyDict: {
          name: 'au',
          type: 'vless',
          server: '16.179.53.161',
          port: 25843,
          uuid: 'u1',
          tls: true,
          servername: 'addons.mozilla.org',
          'client-fingerprint': 'firefox',
          'reality-opts': { 'public-key': 'pbk1', 'short-id': 'sid1' },
          flow: 'xtls-rprx-vision',
        },
      },
    },
    {
      success: true,
      egress_ip: '36.227.228.165',
      country_code: 'TW',
      city: 'Taipei',
      asn: 3462,
      facility_name: 'HiNet',
      facility_confidence: 'B',
      gemini_status: 'FAIL',
      antigravity_tier: 'FAIL',
      gemini_tier: 'FAIL',
      google_tier: 'FALLBACK',
      claude_tier: 'FAIL',
      gpt_tier: 'STRICT',
      meta: {
        proxyDict: {
          name: 'tw',
          type: 'hysteria2',
          server: 'tw.example',
          port: 8443,
          password: 'p1',
          sni: 'tw.example',
          'skip-cert-verify': true,
          obfs: 'salamander',
          'obfs-password': 'op1',
        },
      },
    },
  ];

  const sb = SingBoxBuilder.buildFromProbedNodes(probed, {
    adWhitelist: ['safe.example.com'],
    adBlacklist: ['ads.example.com'],
  });
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(sb), []);

  const byTag = (t) => sb.outbounds.find((o) => o.tag === t);
  assert.equal(byTag('AU-Sydney-AWS-ap-southeast-2-161-01').tls.reality.public_key, 'pbk1');
  assert.equal(byTag('AU-Sydney-AWS-ap-southeast-2-161-01').tls.utls.fingerprint, 'firefox');
  assert.equal(byTag('TW-Taipei-HiNet-Inferred-165-01').obfs.type, 'salamander');
  assert.equal(byTag('GPT-严选').outbounds.length, 2);
  assert.equal(byTag('Claude-严选').outbounds.length, 1);
  assert.equal(byTag('FCM').default, '国内直连');
  assert.equal(sb.route.default_domain_resolver, 'dns-direct');
  assert.equal(sb.inbounds.find((i) => i.type === 'tproxy').listen_port, 7893);
  assert.equal(sb.experimental.clash_api.external_controller, '127.0.0.1:9090');

  // Empty tiered pools must fail closed with route action: reject (no deprecated block outbound)
  const emptyTiered = SingBoxBuilder.buildFromProbedNodes([{
    ...probed[1],
    google_tier: 'FAIL',
    gpt_tier: 'FAIL',
  }]);
  assert.deepEqual(ConfigValidator.validateSingBoxStructure(emptyTiered), []);
  assert.equal(emptyTiered.outbounds.some((o) => o.tag === 'Gemini'), false);
  assert.equal(emptyTiered.outbounds.some((o) => o.type === 'block'), false);
  const gemRule = emptyTiered.route.rules.find((r) => (r.domain || []).includes('gemini.google.com'));
  assert.equal(gemRule.action, 'reject');
  const gptGrp = emptyTiered.outbounds.find((o) => o.tag === 'GPT');
  assert.deepEqual(gptGrp.outbounds, ['节点选择', '自动选择']);

  // Verify trojan, vmess, ss conversions
  assert.equal(toSingBoxOutbound({ type: 'trojan', server: 'a.com', port: 443, password: 'pw', network: 'ws', 'ws-opts': { path: '/ws', headers: { Host: 'h.com' } } }, 't1').transport.type, 'ws');
  assert.equal(toSingBoxOutbound({ type: 'vmess', server: 'b.com', port: 443, uuid: 'u', cipher: 'auto', alterId: 0, tls: true }, 'v1').type, 'vmess');
  assert.equal(toSingBoxOutbound({ type: 'ss', server: 'c.com', port: 8388, cipher: 'aes-256-gcm', password: 'pw' }, 's1').type, 'shadowsocks');
});

test('sing-box drops the XTLS flow variants it does not implement', () => {
  // sing-box implements the plain vision flow only. Xray's Reality UDP
  // variant makes the kernel abort the whole configuration.
  const supported = toSingBoxOutbound({
    type: 'vless',
    server: 'a.com',
    port: 443,
    uuid: 'u',
    flow: 'xtls-rprx-vision',
  }, 'f1');
  assert.equal(supported.flow, 'xtls-rprx-vision');

  const unsupported = toSingBoxOutbound({
    type: 'vless',
    server: 'a.com',
    port: 443,
    uuid: 'u',
    flow: 'xtls-rprx-vision-udp443',
  }, 'f2');
  assert.equal(unsupported.flow, undefined, 'an unsupported flow must be dropped, not forwarded');
  assert.equal(unsupported.type, 'vless', 'the node itself stays usable');
});

test('Orchestrator deduplicates concurrent refreshes and falls back to last valid YAML on error', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gns-test-'));
  try {
    const storage = new Storage(path.join(tmpDir, 'state.sqlite3'));
    let fetchCalls = 0;
    let shouldFail = false;

    const fetcher = {
      async fetchAll() {
        fetchCalls++;
        if (shouldFail) throw new Error('Simulated upstream outage');
        return [{
          sourceId: 's1',
          prefix: '[T]',
          type: 'clash_proxies',
          data: [{ name: 'Node1', type: 'vless', server: '1.1.1.1', port: 443, uuid: 'u' }],
        }];
      },
    };
    const probeRunner = {
      async probeAllNodes(metas) {
        await new Promise((r) => setTimeout(r, 40));
        return metas.map((meta) => ({
          success: true,
          egress_ip: '16.179.53.161',
          country_code: 'AU',
          city: 'Sydney',
          asn: 16509,
          facility_name: 'AWS',
          facility_confidence: 'A',
          gemini_status: 'PASS',
          meta,
        }));
      },
    };
    const settings = { cache: { upstream_ttl_seconds: 1800 }, ads: {} };
    const orc = new Orchestrator({ fetcher, probeRunner, storage, mihomoBin: null, geodataDir: null, settings });

    // Fire 3 concurrent force-refreshes -> must coalesce to 1 fetch
    const [r1, r2, r3] = await Promise.all([
      orc.generateSubscription({ forceRefresh: true }),
      orc.generateSubscription({ forceRefresh: true }),
      orc.generateSubscription({ forceRefresh: true }),
    ]);
    assert.equal(fetchCalls, 1);
    assert.equal(r1.meta.gemini_pass_nodes, 1);
    assert.equal(r1.yaml, r2.yaml);
    assert.equal(r2.yaml, r3.yaml);

    // Subsequent failure -> must return stale fallback YAML cleanly
    shouldFail = true;
    const degraded = await orc.generateSubscription({ forceRefresh: true });
    assert.equal(degraded.meta.stale, true);
    assert.ok(degraded.meta.fallback_reason.includes('Simulated upstream outage'));
    const parsedYaml = yaml.load(degraded.yaml);
    assert.equal(parsedYaml.proxies.length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Node name dedup terminates and stays unique when names hit the 62-char cap', { timeout: 30000 }, async () => {
  // Long city/facility labels from IP intelligence truncate the generated
  // name to 62 chars before the sequence suffix, so two nodes of the same
  // facility collide. Appending '-x' and re-slicing to 62 used to return the
  // identical string forever: an infinite loop that froze the whole build.
  //
  // The builders run synchronously, and node:test's `timeout` option cannot
  // interrupt a synchronous busy loop (the event loop never yields). Run the
  // build in a child process with a hard wall-clock kill instead: a dedup
  // regression then fails this test in 10s rather than hanging the suite.
  const { spawn } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const here = path.dirname(fileURLToPath(import.meta.url));
  const childScript = `
    import { GroupBuilder } from ${JSON.stringify(path.join(here, '../src/groups.mjs'))};
    import { SingBoxBuilder } from ${JSON.stringify(path.join(here, '../src/singbox.mjs'))};
    import { ConfigValidator } from ${JSON.stringify(path.join(here, '../src/validator.mjs'))};
    const mk = (ip) => ({
      success: true,
      egress_ip: ip,
      country_code: 'US',
      city: 'LongCityNameThatKeepsGoingAndGoing',
      asn: 64500,
      facility_name: 'VeryLongFacilityNameAlsoKeepsGoing',
      facility_confidence: 'A',
      gemini_status: 'PASS',
      meta: { proxyDict: { name: 'n', type: 'trojan', server: 'a.example.com', port: 443, password: 'p' } },
    });
    const probed = [mk('1.2.3.4'), mk('1.2.3.5'), mk('1.2.3.6')];
    const cfg = GroupBuilder.buildFromProbedNodes(probed);
    const names = cfg.proxies.map((p) => p.name);
    if (names.length !== 3 || new Set(names).size !== 3) throw new Error('mihomo proxy names must stay unique');
    if (!names.every((n) => n.length <= 62)) throw new Error('mihomo names exceed 62 chars');
    const mihomoErrors = ConfigValidator.validateStructure(cfg);
    if (mihomoErrors.length) throw new Error('mihomo structure errors: ' + JSON.stringify(mihomoErrors));
    const sb = SingBoxBuilder.buildFromProbedNodes(probed);
    const nodeTags = sb.outbounds
      .filter((o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(o.type))
      .map((o) => o.tag);
    if (nodeTags.length !== 3 || new Set(nodeTags).size !== 3) throw new Error('sing-box tags must stay unique');
    if (!nodeTags.every((t) => t.length <= 62)) throw new Error('sing-box tags exceed 62 chars');
    const sbErrors = ConfigValidator.validateSingBoxStructure(sb);
    if (sbErrors.length) throw new Error('sing-box structure errors: ' + JSON.stringify(sbErrors));
    console.log('DEDUP_CHILD_OK');
  `;
  const outcome = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', childScript], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const killer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('dedup build hung past 10s: the 62-char infinite-loop regression is back'));
    }, 10000);
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', (err) => { clearTimeout(killer); reject(err); });
    child.on('close', (code, signal) => {
      clearTimeout(killer);
      resolve({ code, signal, stdout, stderr });
    });
  });
  assert.equal(outcome.signal, null, 'the build child must exit on its own, not be killed');
  assert.equal(outcome.code, 0, `dedup build child failed: ${outcome.stderr}`);
  assert.ok(outcome.stdout.includes('DEDUP_CHILD_OK'), 'both kernels must build all three long-name nodes');
});

test('Orchestrator fast path never pairs fresh YAML with a stale sing-box profile', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gns-pair-test-'));
  try {
    const storage = new Storage(path.join(tmpDir, 'state.sqlite3'));
    const fetcher = {
      async fetchAll() {
        return [{
          sourceId: 's1',
          prefix: '[T]',
          type: 'clash_proxies',
          data: [{ name: 'Node1', type: 'vless', server: '1.1.1.1', port: 443, uuid: 'u' }],
        }];
      },
    };
    const probeRunner = {
      async probeAllNodes(metas) {
        return metas.map((meta) => ({
          success: true,
          egress_ip: '16.179.53.161',
          country_code: 'AU',
          city: 'Sydney',
          asn: 16509,
          facility_name: 'AWS',
          facility_confidence: 'A',
          gemini_status: 'PASS',
          meta,
        }));
      },
    };
    const settings = { cache: { upstream_ttl_seconds: 1800 }, ads: {} };
    const orc = new Orchestrator({ fetcher, probeRunner, storage, mihomoBin: null, geodataDir: null, settings });
    await orc.generateSubscription({ forceRefresh: true });

    // Simulate the split state a pre-singbox build leaves behind: the YAML
    // cache entry is still fresh while the sing-box entry has expired.
    const yamlEntry = storage.getSubCache('sub_probed_clash_yaml', true);
    storage.setSubCache('sub_probed_clash_yaml', yamlEntry.value, yamlEntry.meta, 1800);
    const sbEntry = storage.getSubCache('sub_probed_singbox_json', true);
    storage.setSubCache('sub_probed_singbox_json', '{"stale":true}', sbEntry.meta, -1);

    const result = await orc.generateSubscription();
    assert.ok(result.singbox, 'a paired sing-box profile must always be returned');
    const parsed = JSON.parse(result.singbox);
    assert.notEqual(parsed.stale, true, 'the sing-box profile must be regenerated, not the expired one');
    assert.deepEqual(ConfigValidator.validateSingBoxStructure(parsed), []);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('API server enforces auth, redacts secrets, and serves valid YAML', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gns-api-test-'));
  let server;
  try {
    const storage = new Storage(path.join(tmpDir, 'state.sqlite3'));
    const fetcher = {
      async fetchAll() {
        return [{
          sourceId: 's1',
          prefix: '[T]',
          type: 'clash_proxies',
          data: [{ name: 'N1', type: 'vless', server: '1.1.1.1', port: 443, uuid: 'super-secret-uuid-999' }],
        }];
      },
    };
    const probeRunner = {
      async probeAllNodes(metas) {
        return metas.map((meta) => ({
          success: true,
          egress_ip: '16.179.53.161',
          country_code: 'AU',
          city: 'Sydney',
          asn: 16509,
          facility_name: 'AWS',
          facility_confidence: 'A',
          gemini_status: 'PASS',
          gemini_details: { api_supported: true, web_app_ok: true, oauth_reachable: true },
          intel_sources: ['PTR', 'RDAP'],
          meta,
        }));
      },
    };
    const settings = { server: { token: 'tok-test-123' }, cache: { upstream_ttl_seconds: 1800 }, ads: {} };
    const orc = new Orchestrator({ fetcher, probeRunner, storage, mihomoBin: null, geodataDir: null, settings });
    await orc.generateSubscription({ forceRefresh: true });
    // Store simulated node row as ProbeRunner does
    storage.upsertNode({
      fingerprint: 'fp1234567890abcd',
      source_id: 's1',
      original_name: 'N1',
      normalized_name: 'AU-Sydney-AWS',
      protocol: 'vless',
      egress_ip: '16.179.53.161',
      country_code: 'AU',
      city: 'Sydney',
      asn: 16509,
      as_name: 'AMAZON-02',
      facility_name: 'AWS',
      facility_confidence: 'A',
      intel_sources: ['PTR', 'RDAP'],
      gemini_status: 'PASS',
      gemini_details: { api_supported: true, web_app_ok: true, oauth_reachable: true },
    });

    server = createApiServer({ orchestrator: orc, storage, settings });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    const hz = await fetch(`${base}/healthz`);
    assert.equal(hz.status, 200);
    const hzJson = await hz.json();
    assert.equal(hzJson.status, 'ok');
    assert.equal(JSON.stringify(hzJson).includes('tok-test-123'), false);

    const badSub = await fetch(`${base}/sub/wrong`);
    assert.equal(badSub.status, 403);

    const okSub = await fetch(`${base}/sub/tok-test-123`);
    assert.equal(okSub.status, 200);
    const yamlTxt = await okSub.text();
    assert.ok(yaml.load(yamlTxt).proxies.length === 1);

    const sbSub = await fetch(`${base}/singbox/tok-test-123`);
    assert.equal(sbSub.status, 200);
    const sbJson = await sbSub.json();
    assert.deepEqual(ConfigValidator.validateSingBoxStructure(sbJson), []);

    const sbQuery = await fetch(`${base}/sub/tok-test-123?format=singbox`);
    assert.equal(sbQuery.status, 200);
    const sbQueryJson = await sbQuery.json();
    assert.equal(sbQueryJson.route.final, '漏网之鱼');

    const adminNodes = await fetch(`${base}/admin/nodes?token=tok-test-123&format=json`);
    assert.equal(adminNodes.status, 200);
    const adminTxt = await adminNodes.text();
    assert.equal(adminTxt.includes('super-secret-uuid-999'), false);
  } finally {
    if (server) await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
