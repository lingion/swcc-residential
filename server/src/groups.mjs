// Health-check URLs. Both kernels probe with HTTP HEAD, so any endpoint that
// 404s on HEAD (e.g. chatgpt.com/cdn-cgi/trace) must not be used here.
//
// api.openai.com/v1/models answers 401 "Missing bearer authentication" from a
// reachable, unblocked egress, and RSTs the TLS handshake from a blocked one.
// 401 is therefore the most reliable "region-ok" signal and is what community
// region-check scripts key on. chatgpt.com answers 200 (logged-out shell) or
// 403 (Cloudflare WAF; the real app still works), while a blocked region
// answers 403 with unsupported_country -- that distinction is handled by the
// server-side probe, not by the client health check.
const HEALTH_NEUTRAL = 'https://www.gstatic.com/generate_204';
const HEALTH_GPT = { url: 'https://api.openai.com/v1/models', expectedStatus: '401' };
const HEALTH_CLAUDE = { url: 'https://api.anthropic.com/v1/models', expectedStatus: '401' };

// Regions OpenAI and Anthropic do not serve (verified against each vendor's
// supported-regions page). Kept separate from Gemini's list because the three
// vendors disagree: Gemini lists Hong Kong as supported, OpenAI and Anthropic
// do not.
const OPENAI_BLOCKED = new Set(['CN', 'HK', 'MO', 'RU', 'IR', 'KP', 'BY', 'VE', 'CU', 'SY']);
const ANTHROPIC_BLOCKED = new Set(['CN', 'HK', 'MO', 'RU', 'IR', 'KP', 'BY', 'VE', 'CU', 'SY']);

const COUNTRY_DISPLAY = {
  AU: '澳大利亚',
  DE: '德国',
  TW: '台湾',
  US: '美国',
  SG: '新加坡',
  JP: '日本',
  HK: '香港',
  KR: '韩国',
  GB: '英国',
  IN: '印度',
  ID: '印度尼西亚',
  NL: '荷兰',
  FR: '法国',
  CA: '加拿大',
};

function sanitizeName(name) {
  return String(name || '')
    .replace(/[:{}\[\],&*#?|<>!=%@`"'\\]/g, '')
    .replace(/\s+/g, '-')
    .slice(0, 62);
}

/**
 * Generates automatic node names strictly from probed egress IP & facility confidence
 * and compiles 3-layer Mihomo strategy groups + rules with zero DIRECT leakage.
 */
export class GroupBuilder {
  static _buildGeneralServiceGroup(prefix, allNodes, leading = []) {
    const autoName = `${prefix}-自动选择`;
    const fallbackName = `${prefix}-故障转移`;
    const pool = allNodes.length > 0 ? [...allNodes] : ['REJECT'];
    return [
      {
        name: prefix,
        type: 'select',
        proxies: [...leading, autoName, fallbackName, '节点选择', ...pool],
      },
      {
        name: autoName,
        type: 'url-test', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        tolerance: 50,
        proxies: pool,
      },
      {
        name: fallbackName,
        type: 'fallback', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        proxies: pool,
      },
    ];
  }

  static _buildHardServiceGroups(prefix, strictList, nonStrictList, health) {
    const strictPool = strictList.length > 0 ? [...strictList] : ['REJECT'];
    const nonStrictPool = nonStrictList.length > 0 ? [...nonStrictList] : ['REJECT'];
    const autoName = `${prefix}-严选自动`;
    const fbName = `${prefix}-严选故障转移`;
    const strictName = `${prefix}-严选`;
    const nonStrictName = `${prefix}-非严选`;
    // Auto first: it health-checks the service itself every interval and
    // fails over without user action. Manual strict is kept only as an
    // override, and general groups stay available when the strict pool is
    // empty so the user is never locked into a REJECT-backed group.
    const top = strictList.length > 0
      ? [autoName, fbName, strictName, nonStrictName, '节点选择', '自动选择']
      : ['节点选择', '自动选择', autoName, strictName, nonStrictName];
    const timed = (name, type) => ({
      name,
      type,
      lazy: false,
      url: health.url,
      'expected-status': health.expectedStatus,
      interval: 300,
      tolerance: 50,
      proxies: strictPool,
    });
    return [
      { name: prefix, type: 'select', proxies: top },
      timed(autoName, 'url-test'),
      timed(fbName, 'fallback'),
      { name: strictName, type: 'select', proxies: strictPool },
      { name: nonStrictName, type: 'select', proxies: nonStrictPool },
    ];
  }

  static _buildTieredServiceGroups(prefix, strictList, fallbackList) {
    const anyList = [...strictList, ...fallbackList];
    const hasStrict = strictList.length > 0;
    const hasAny = anyList.length > 0;
    const strictPool = hasStrict ? [...strictList] : ['REJECT'];
    const anyPool = hasAny ? [...anyList] : ['REJECT'];

    const autoName = `${prefix}-严选自动`;
    const fbName = `${prefix}-严选故障转移`;
    const strictName = `${prefix}-严选`;
    const nonStrictName = `${prefix}-非严选`;

    let topProxies;
    if (!hasAny) {
      topProxies = ['REJECT'];
    } else if (hasStrict) {
      topProxies = [autoName, fbName, strictName, nonStrictName];
    } else {
      topProxies = [nonStrictName, autoName, fbName, strictName];
    }

    return [
      {
        name: prefix,
        type: 'select',
        proxies: topProxies,
      },
      {
        name: autoName,
        type: 'url-test', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        tolerance: 50,
        proxies: strictPool,
      },
      {
        name: fbName,
        type: 'fallback', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        proxies: strictPool,
      },
      {
        name: strictName,
        type: 'select',
        proxies: strictPool,
      },
      {
        name: nonStrictName,
        type: 'select',
        proxies: anyPool,
      },
    ];
  }

  static buildFromProbedNodes(probedResults, options = {}) {
    const activeNodes = [];
    const agStrictNodes = [];
    const agFallbackNodes = [];
    const geminiStrictNodes = [];
    const geminiFallbackNodes = [];
    const googleStrictNodes = [];
    const googleFallbackNodes = [];
    const claudeStrictNodes = [];
    const claudeNonStrictNodes = [];
    const gptStrictNodes = [];
    const gptNonStrictNodes = [];
    const nodeCountry = new Map();
    const countryGroups = new Map();
    const facilityGroups = new Map();
    const asnGroups = new Map();
    const seqCounters = new Map();
    const seenNames = new Set();

    for (const res of probedResults) {
      if (!res.success || !res.egress_ip) continue;

      const rawNode = structuredClone(res.meta.proxyDict);
      const egressIp = res.egress_ip;
      const cc = res.country_code || 'XX';
      const city = res.city || 'Unknown';
      const grade = res.facility_confidence || 'D';
      const fac = res.facility_name || 'Unknown';
      const lastOctet = egressIp.includes('.') ? egressIp.split('.').pop() : egressIp.split(':').pop();

      const key = `${cc}-${city}-${fac}`;
      const seq = (seqCounters.get(key) || 0) + 1;
      seqCounters.set(key, seq);

      // Grade B gets -B suffix per Section 6.1; Grade C/D use City-ASN/Unknown without fabricating facility names
      let facLabel = fac;
      if (grade === 'B') facLabel = `${fac}-Inferred`;
      else if (grade === 'C' && res.asn > 0) facLabel = `AS${res.asn}`;
      else if (grade === 'D') facLabel = res.asn > 0 ? `Unknown-AS${res.asn}` : `Unknown`;

      let baseName = sanitizeName(`${cc}-${city}-${facLabel}-${lastOctet}-${String(seq).padStart(2, '0')}`);
      while (seenNames.has(baseName)) {
        const alt = `${baseName}-x`;
        baseName = alt.slice(0, 62);
      }
      seenNames.add(baseName);

      rawNode.name = baseName;
      rawNode.udp = true;
      activeNodes.push(rawNode);
      nodeCountry.set(baseName, String(cc).toUpperCase());

      if (!countryGroups.has(cc)) countryGroups.set(cc, []);
      countryGroups.get(cc).push(baseName);

      // Section 6.2: Only A and B confidence enter specific facility groups
      if ((grade === 'A' || grade === 'B') && fac !== 'Unknown') {
        const facGroupName = grade === 'A' ? `机房-${fac}` : `机房-${fac}-推定`;
        if (!facilityGroups.has(facGroupName)) facilityGroups.set(facGroupName, []);
        facilityGroups.get(facGroupName).push(baseName);
      }

      if (res.asn > 0) {
        const asnGroupName = `ASN-AS${res.asn}`;
        if (!asnGroups.has(asnGroupName)) asnGroups.set(asnGroupName, []);
        asnGroups.get(asnGroupName).push(baseName);
      }

      const agTier = res.antigravity_tier || res.gemini_details?.antigravity_tier || 'FAIL';
      if (agTier === 'STRICT') agStrictNodes.push(baseName);
      else if (agTier === 'FALLBACK') agFallbackNodes.push(baseName);

      const geminiTier =
        res.gemini_tier ||
        res.gemini_details?.gemini_tier ||
        (res.gemini_status === 'PASS' ? 'STRICT' : 'FAIL');
      if (geminiTier === 'STRICT') geminiStrictNodes.push(baseName);
      else if (geminiTier === 'FALLBACK') geminiFallbackNodes.push(baseName);

      const googleTier =
        res.google_tier ||
        res.gemini_details?.google_tier ||
        (res.gemini_details?.google_clean
          ? 'STRICT'
          : res.gemini_details?.google_reachable
            ? 'FALLBACK'
            : res.gemini_status === 'PASS'
              ? 'STRICT'
              : 'FAIL');
      if (googleTier === 'STRICT') googleStrictNodes.push(baseName);
      else if (googleTier === 'FALLBACK') googleFallbackNodes.push(baseName);

      const ccUpper = nodeCountry.get(baseName);
      // Non-strict = reachable node in a region the vendor serves, but which
      // did not pass every strict endpoint check. Blocked regions never enter.
      const claudeTier = res.claude_tier || res.gemini_details?.claude_tier || 'FAIL';
      if (claudeTier === 'STRICT') claudeStrictNodes.push(baseName);
      else if (!ANTHROPIC_BLOCKED.has(ccUpper)) claudeNonStrictNodes.push(baseName);

      const gptTier = res.gpt_tier || res.gemini_details?.gpt_tier || 'FAIL';
      if (gptTier === 'STRICT') gptStrictNodes.push(baseName);
      else if (!OPENAI_BLOCKED.has(ccUpper)) gptNonStrictNodes.push(baseName);
    }

    const allProxyNames = activeNodes.map((n) => n.name);
    if (allProxyNames.length === 0) {
      throw new Error('Zero nodes passed real egress IP probing');
    }

    // AI-Other pool excludes every region any AI vendor blocks, keyed on the
    // probed country code rather than the node-name prefix.
    const AI_BLOCKED = new Set([...OPENAI_BLOCKED, ...ANTHROPIC_BLOCKED]);
    const aiPool = allProxyNames.filter((n) => !AI_BLOCKED.has(nodeCountry.get(n)));
    const aiPoolSafe = aiPool.length > 0 ? aiPool : allProxyNames;

    const proxyGroups = [
      {
        name: '节点选择',
        type: 'select',
        proxies: ['自动选择', '故障转移', ...allProxyNames],
      },
      {
        name: '自动选择',
        type: 'url-test', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        tolerance: 50,
        proxies: [...allProxyNames],
      },
      {
        name: '故障转移',
        type: 'fallback', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        proxies: [...allProxyNames],
      },
      // Tiered service groups (strictest -> loosest): AntiGravity > Gemini > Google
      // Empty pools fail closed to REJECT; never mix unverified nodes or DIRECT.
      ...GroupBuilder._buildTieredServiceGroups('AntiGravity', agStrictNodes, agFallbackNodes),
      ...GroupBuilder._buildTieredServiceGroups('Gemini', geminiStrictNodes, geminiFallbackNodes),
      ...GroupBuilder._buildTieredServiceGroups('Google', googleStrictNodes, googleFallbackNodes),
      ...GroupBuilder._buildHardServiceGroups('Claude', claudeStrictNodes, claudeNonStrictNodes, HEALTH_CLAUDE),
      ...GroupBuilder._buildHardServiceGroups('GPT', gptStrictNodes, gptNonStrictNodes, HEALTH_GPT),
      ...GroupBuilder._buildGeneralServiceGroup('微软', allProxyNames),
      ...GroupBuilder._buildGeneralServiceGroup('Apple', allProxyNames),
      ...GroupBuilder._buildGeneralServiceGroup('FCM', allProxyNames, ['国内直连']),
      {
        name: 'AI-Other',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...aiPoolSafe],
      },
      {
        name: 'YouTube',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...allProxyNames],
      },
      {
        name: 'Telegram',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...allProxyNames],
      },
      {
        name: 'GitHub',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...allProxyNames],
      },
      {
        name: 'Meta',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...allProxyNames],
      },
      {
        name: 'Linux.do',
        type: 'select',
        proxies: ['节点选择', '自动选择', ...allProxyNames],
      },
    ];

    // Geographic Groups (strictly from real probed egress IP)
    for (const [cc, list] of countryGroups.entries()) {
      const label = COUNTRY_DISPLAY[cc] || cc;
      proxyGroups.push({
        name: `${label} (实测出口)`,
        type: 'url-test', lazy: false,
        url: HEALTH_NEUTRAL,
        interval: 300,
        tolerance: 50,
        proxies: list,
      });
    }

    // Verified/Inferred Facility Groups (Grade A/B only)
    for (const [fName, list] of facilityGroups.entries()) {
      proxyGroups.push({
        name: fName,
        type: 'select',
        proxies: list,
      });
    }

    // Major ASN Groups (>= 2 nodes)
    for (const [aName, list] of asnGroups.entries()) {
      if (list.length >= 2) {
        proxyGroups.push({
          name: aName,
          type: 'select',
          proxies: list,
        });
      }
    }

    // Domestic, Toggleable Ads (Section 8.2), and Final Fallback
    proxyGroups.push(
      {
        name: '国内直连',
        type: 'select',
        proxies: ['DIRECT'],
      },
      {
        name: '广告拦截',
        type: 'select',
        proxies: ['REJECT', 'PASS', '国内直连'],
      },
      {
        name: '漏网之鱼',
        type: 'select',
        proxies: ['节点选择', '自动选择'],
      }
    );

    // Rules strictly ordered per Section 7.3, 8.1 & Antigravity endpoints
    const adWhitelistRules = (options.adWhitelist || []).map((d) => `DOMAIN-SUFFIX,${d},国内直连`);
    const adBlacklistRules = (options.adBlacklist || []).map((d) => `DOMAIN-SUFFIX,${d},广告拦截`);

    const rules = [
      'AND,((NETWORK,udp),(DST-PORT,443)),REJECT',
      ...adWhitelistRules,
      ...adBlacklistRules,
      'GEOSITE,category-ads-all,广告拦截',

      // Mainland and LAN rules come before all overseas service groups.
      // Service-specific @cn rules below are narrower exceptions for Microsoft
      // and Apple where the same vendor has both mainland and global endpoints.
      'IP-CIDR,127.0.0.0/8,国内直连',
      'IP-CIDR,172.16.0.0/12,国内直连',
      'IP-CIDR,192.168.0.0/16,国内直连',
      'IP-CIDR,10.0.0.0/8,国内直连',
      'GEOIP,LAN,国内直连,no-resolve',
      // International WorkBuddy / CodeBuddy (.ai) domains resolve to Tencent
      // EdgeOne / overseas CDN IPs (43.168/43.169/43.174) that stale GeoIP/Geosite
      // CN databases can misclassify as mainland CN. Route them to AI-Other before
      // CN rules while keeping mainland domains (workbuddy.cn, copilot.tencent.com)
      // on GEOSITE,cn / DIRECT.
      'DOMAIN-SUFFIX,workbuddy.ai,AI-Other',
      'DOMAIN-SUFFIX,codebuddy.ai,AI-Other',
      'GEOSITE,cn,国内直连',

      // 1. Strictest: AntiGravity / Gemini Code Assist endpoints BEFORE Gemini & broad Google
      'DOMAIN-SUFFIX,cloudaicompanion.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,aisandbox-pa.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,aicode.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,jetski-webchannel.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,optimizationguide-pa.googleapis.com,AntiGravity',
      'DOMAIN-SUFFIX,signaler-pa.clients6.google.com,AntiGravity',
      'DOMAIN-KEYWORD,cloudaicompanion,AntiGravity',
      'DOMAIN-KEYWORD,cloudcode,AntiGravity',
      'DOMAIN-KEYWORD,antigravity,AntiGravity',

      // 2. Medium: Gemini Web & AI Studio BEFORE broad Google
      'DOMAIN,gemini.google.com,Gemini',
      'DOMAIN-SUFFIX,bard.google.com,Gemini',
      'DOMAIN-SUFFIX,generativelanguage.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,proactivebackend-pa.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,alkalimakersuite-pa.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,aistudio.google.com,Gemini',
      'DOMAIN-KEYWORD,gemini,Gemini',
      'DOMAIN,oauth2.googleapis.com,Gemini',
      'DOMAIN,accounts.google.com,Gemini',
      'DOMAIN-SUFFIX,deepmind.com,Gemini',
      'DOMAIN-SUFFIX,deepmind.google,Gemini',
      // Gemini Android app backends observed from the device. These must stay
      // on the strict residential-backed group instead of falling through to
      // broad Google or the default-direct FCM group.
      'DOMAIN-SUFFIX,robinfrontend-pa.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,signaler-pa.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,play-fe.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,play.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,android.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,firebaselogging.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,notifications-ueeshp-pa.googleapis.com,Gemini',
      'DOMAIN-SUFFIX,firebaseinstallations.googleapis.com,Gemini',

      // Claude Code / Claude web / Anthropic API. This group is hard-gated by
      // api.anthropic.com + claude.ai + platform.claude.com + sso.claude.com.
      'DOMAIN,api.anthropic.com,Claude',
      'DOMAIN-SUFFIX,anthropic.com,Claude',
      'DOMAIN-SUFFIX,claude.ai,Claude',
      'DOMAIN,claude.com,Claude',
      'DOMAIN,platform.claude.com,Claude',
      'DOMAIN,sso.claude.com,Claude',
      'DOMAIN,mcp-proxy.anthropic.com,Claude',
      'DOMAIN,downloads.claude.ai,Claude',
      'DOMAIN-SUFFIX,claudeusercontent.com,Claude',
      'DOMAIN-SUFFIX,claudemcpcontent.com,Claude',
      'DOMAIN,code.claude.com,Claude',
      'DOMAIN,bridge.claudeusercontent.com,Claude',

      // OpenAI / ChatGPT web, mobile & API. Hard-gated by 5-endpoint TLS probe
      // to filter out nodes with TLS handshake ECONNRESET or 443 timeouts.
      // The login flow, Cloudflare Turnstile and WorkOS SSO must egress from the
      // same IP as the app itself, otherwise OpenAI flags the session.
      'GEOSITE,openai,GPT',
      'DOMAIN-SUFFIX,openai.com,GPT',
      'DOMAIN-SUFFIX,chatgpt.com,GPT',
      'DOMAIN-SUFFIX,oaistatic.com,GPT',
      'DOMAIN-SUFFIX,oaiusercontent.com,GPT',
      'DOMAIN-SUFFIX,oaistatsig.com,GPT',
      'DOMAIN-SUFFIX,chat.com,GPT',
      'DOMAIN,auth0.openai.com,GPT',
      'DOMAIN,cdn.workos.com,GPT',
      'DOMAIN,setup.workos.com,GPT',
      'DOMAIN,forwarder.workos.com,GPT',
      'DOMAIN,frontend-apps-multi-region.workos.com,GPT',
      'DOMAIN,images.workoscdn.com,GPT',
      'DOMAIN,challenges.cloudflare.com,GPT',
      'DOMAIN,client-api.arkoselabs.com,GPT',
      'DOMAIN,openai-api.arkoselabs.com,GPT',

      // Microsoft: mainland-labelled geosite entries and official China domains
      // stay DIRECT; the remaining Microsoft estate uses a dedicated group.
      'GEOSITE,microsoft@cn,国内直连',
      'DOMAIN-SUFFIX,microsoft.cn,国内直连',
      'DOMAIN-SUFFIX,azure.cn,国内直连',
      'DOMAIN-SUFFIX,office365.cn,国内直连',
      'DOMAIN-SUFFIX,office.com.cn,国内直连',
      'GEOSITE,microsoft,微软',
      'DOMAIN-SUFFIX,microsoft.com,微软',
      'DOMAIN-SUFFIX,microsoftonline.com,微软',
      'DOMAIN-SUFFIX,office.com,微软',
      'DOMAIN-SUFFIX,office365.com,微软',
      'DOMAIN-SUFFIX,sharepoint.com,微软',
      'DOMAIN-SUFFIX,teams.microsoft.com,微软',
      'DOMAIN-SUFFIX,teams.cloud.microsoft,微软',
      'DOMAIN-SUFFIX,live.com,微软',
      'DOMAIN-SUFFIX,onedrive.com,微软',
      'DOMAIN-SUFFIX,1drv.ms,微软',

      // Apple: mainland-labelled geosite entries and China service domains
      // stay DIRECT; global Apple CDN/iCloud/App Store traffic is isolated.
      'GEOSITE,apple@cn,国内直连',
      'DOMAIN-SUFFIX,apple.cn,国内直连',
      'DOMAIN-SUFFIX,apple.com.cn,国内直连',
      'GEOSITE,apple,Apple',
      'DOMAIN-SUFFIX,apple.com,Apple',
      'DOMAIN-SUFFIX,icloud.com,Apple',
      'DOMAIN-SUFFIX,mzstatic.com,Apple',
      'DOMAIN-SUFFIX,itunes.apple.com,Apple',
      'DOMAIN-SUFFIX,apps.apple.com,Apple',
      'DOMAIN-SUFFIX,apple-mapkit.com,Apple',

      // Meta family: Facebook / Instagram / Threads. Routed before broad
      // Google so these strict-IP services never land in a generic group.
      'GEOSITE,facebook,Meta',
      'DOMAIN-SUFFIX,facebook.com,Meta',
      'DOMAIN-SUFFIX,fbcdn.net,Meta',
      'DOMAIN-SUFFIX,instagram.com,Meta',
      'DOMAIN-SUFFIX,cdninstagram.com,Meta',
      'DOMAIN-SUFFIX,threads.net,Meta',
      'DOMAIN-KEYWORD,threads,Meta',

      // FCM must precede broad Google rules. The official FCM host family is
      // kept in its own group so it can be tested independently.
      'GEOSITE,googlefcm,FCM',
      'DOMAIN-SUFFIX,fcm.googleapis.com,FCM',
      'DOMAIN-SUFFIX,iid.googleapis.com,FCM',
      'DOMAIN-SUFFIX,firebaseinstallations.googleapis.com,FCM',
      'DOMAIN-SUFFIX,mtalk.google.com,FCM',
      'DOMAIN-SUFFIX,mtalk4.google.com,FCM',
      'DOMAIN,alt1-mtalk.google.com,FCM',
      'DOMAIN,alt2-mtalk.google.com,FCM',
      'DOMAIN,alt3-mtalk.google.com,FCM',
      'DOMAIN,alt4-mtalk.google.com,FCM',
      'DOMAIN,alt5-mtalk.google.com,FCM',
      'DOMAIN,alt6-mtalk.google.com,FCM',
      'DOMAIN,alt7-mtalk.google.com,FCM',
      'DOMAIN,alt8-mtalk.google.com,FCM',
      'DOMAIN,mtalk-dev.google.com,FCM',
      'DOMAIN,mtalk-staging.google.com,FCM',
      'DOMAIN-SUFFIX,android.apis.google.com,FCM',
      'DOMAIN-SUFFIX,device-provisioning.googleapis.com,FCM',


      // Linux.do is strict about datacenter IPs; routed before the broad
      // Google rules so it reaches its dedicated residential-backed group.
      'DOMAIN-SUFFIX,linux.do,Linux.do',

      // 3. Streaming / Loosest Google (verified Google-reachable only) / Dev
      'GEOSITE,youtube,YouTube',
      'GEOSITE,google,Google',
      'DOMAIN-SUFFIX,google.com,Google',
      'DOMAIN-SUFFIX,googleapis.com,Google',
      'DOMAIN-SUFFIX,gstatic.com,Google',
      'GEOSITE,telegram,Telegram',
      'GEOIP,telegram,Telegram',
      'GEOSITE,github,GitHub',

      // Only apply China IP fallback after every service-specific rule,
      // including broad Google/YouTube and development services.
      'GEOIP,CN,国内直连',

      // Final Fallback (Never DIRECT!)
      'MATCH,漏网之鱼',
    ];

    return {
      port: 7890,
      'socks-port': 7891,
      'redir-port': 7892,
      'tproxy-port': 7893,
      'mixed-port': 7890,
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'info',
      ipv6: false,
      'external-controller': '127.0.0.1:9090',
      'tcp-concurrent': true,
      'unified-delay': true,
      profile: {
        // Keep the user's group selection across restarts; without this a
        // manually pinned node resets to the group default on every reload.
        'store-selected': true,
        'store-fake-ip': true,
      },
      sniffer: {
        enable: true,
        'force-dns-mapping': true,
        'parse-pure-ip': true,
        'override-destination': false,
        sniff: {
          HTTP: {
            ports: [80, '8080-8880'],
            'override-destination': true,
          },
          TLS: {
            ports: [443, 8443],
          },
          QUIC: {
            ports: [443, 8443],
          },
        },
      },
      // fake-ip + remote DoH + respect-rules is the community-standard shape
      // for CN egress: domestic resolvers return poisoned answers for blocked
      // domains, so foreign names must be resolved through the proxy, and
      // fake-ip preserves the domain for TPROXY/REDIRECT so routing never
      // degrades to IP matching. Mainland domains resolve to real IPs so
      // direct/bypassed apps still connect.
      dns: {
        enable: true,
        // Binds all interfaces because the Android TPROXY setup hijacks DNS
        // via iptables REDIRECT; a loopback-only listener would drop those.
        listen: '0.0.0.0:1053',
        ipv6: false,
        'enhanced-mode': 'fake-ip',
        'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter': ['geosite:cn', '*.lan', 'localhost.ptlogin2.qq.com', '+.stun.*.*', '+.stun.*.*.*'],
        'fake-ip-filter-mode': 'blacklist',
        'prefer-h3': false,
        'respect-rules': true,
        // Foreign names ONLY via overseas DoH. mihomo queries every nameserver
        // concurrently and keeps the fastest answer, and a domestic DoH (doh.pub)
        // always wins the race with a poisoned answer for blocked domains --
        // observed live: www.google.com -> 104.244.42.197 (Twitter).
        nameserver: ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'],
        'proxy-server-nameserver': ['223.5.5.5', '119.29.29.29'],
        // Domestic DoH is fine here: direct-nameserver only serves hosts that
        // already matched a direct rule (geosite:cn / GEOIP,CN).
        'direct-nameserver': ['https://doh.pub/dns-query', '223.5.5.5', '119.29.29.29'],
        'direct-nameserver-follow-policy': false,
        fallback: [],
      },
      proxies: activeNodes,
      'proxy-groups': proxyGroups,
      rules,
    };
  }
}
