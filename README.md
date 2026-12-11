<h1 align="center">SWCC Node Selector</h1>
<p align="center"><strong>Socialism with Chinese Characteristics Node Selector · 中国特色社会主义节点选择器</strong></p>
<p align="center">Cloud-probed dual-core (Mihomo &amp; sing-box 1.12+) network routing and edge node quality orchestration system tailored for the Mainland China network environment.</p>

> This repository supports optional, operator-supplied residential egress. See [the English guide](RESIDENTIAL.en.md) for configuration, screening, and fork deployment. Exit credentials and operator-specific endpoints are not included.

<p align="center"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>

## Overview

**SWCC Node Selector** is an automated network observability, route-splitting, and configuration orchestration project engineered specifically for the real-world network conditions of Mainland China. Designed to support cross-border academic research, international developer collaboration, and multi-cloud service reliability, it continuously verifies egress quality in the cloud and compiles validated profiles for both **Mihomo** and **sing-box 1.12+**.

Key capabilities:

- **Dual-core profile parity:** Generates synchronized **Mihomo YAML** and **sing-box 1.12+ JSON** (using remote `.srs` rule sets, modern DNS server structs, `default_domain_resolver`, and action-based sniffing) from a single probe pass, verified natively by `mihomo -t` and `sing-box check`.
- **Mainland-first traffic governance:** Prioritizes domestic direct routing for LAN, Mainland domains/IPs, localized Microsoft/Apple Mainland services, and Android FCM push channels to minimize latency and avoid unnecessary international hops.
- **Multi-service egress verification:** Independently probes egress IP consensus, multi-round stability, IPv6 cleanliness, TLS handshake integrity, and service-level availability for international developer and AI research platforms (**OpenAI / GPT**, **Claude**, **Gemini**, **AntiGravity**, **Google**, and other AI services).
- **Dedicated international service routing:** Routes WorkBuddy / CodeBuddy `.ai` domains, Linux.do, and Meta services through dedicated groups before broad China or Google rules; `.cn` and other mainland-branded domains retain direct routing.
- **Optional residential egress screening:** Validates operator-supplied exits through real proxy connections, multiple connectivity targets, offline ASN/anonymity intelligence, PTR evidence, egress-IP deduplication, and a configurable standard-pool limit.
- **Transparent proxy ready:** Exposes `mixed` (`7890`), `redirect` (`7892`), `tproxy` (`7893`), DNS (`1053`), domain sniffing, and Clash API (`127.0.0.1:9090`) out of the box for Linux/Android TPROXY deployments (e.g., Box for Root, Surfing, AsteriskMETA, Zashboard).

## Quick start

Paste the private profile URL provided by your deployment operator into a compatible client and enable rule mode:

- **Mihomo / Clash Meta clients:** `/sub/<token>`
- **sing-box 1.12+ clients:** `/singbox/<token>` or `/sub/<token>?format=singbox`
- **Deployment status:** `/status/<token>` (returns `generated_at`, active node count, and per-service strict pool sizes)

An optional, fully separate free-node subscription is also available. It uses its own sources, its own token, its own groups and its own rules, and never mixes with the residential exits:

- **Free-node profile:** `/free/<free-token>`
- **Free-node status:** `/free-status/<free-token>` (returns pool size, alive count, published count and region coverage)

## Service quality gates

All candidate nodes are probed through isolated single-node runtime instances. Nodes are named from verified egress IP and facility intelligence rather than unverified upstream labels.

| Service | Minimum / Hard Gate | Strict Pool Requirements | Empty-Pool Behavior |
| --- | --- | --- | --- |
| **GPT (OpenAI)** | Concurrent 5-endpoint TLS & reachability check (`chatgpt.com`, `backend-api`, `api.openai.com`, `auth.openai.com`, mobile status); rejects TLS `ECONNRESET`, 443 timeouts, Cloudflare challenges, and regional 403s. | Non-blocked egress country, exit IP consensus, multi-round IP stability, and clean IPv6 check. | Top-level `GPT` falls back to general selection; `GPT-严选` fails closed. |
| **Claude (Anthropic)** | Concurrent 4-endpoint probe (`api.anthropic.com`, `claude.ai`, `platform.claude.com`, `sso.claude.com`). | Claude country allowlist, exit IP consensus, multi-round stability, and clean IPv6 check. | Top-level `Claude` falls back to general selection; `Claude-严选` fails closed. |
| **AntiGravity** | Passes Gemini minimum, backend reachability, clean Google Search, IPv6 check, exit IP consensus, and at least two consistent Google region signals (plus authenticated `loadCodeAssist` when token is provided). | Stable exit IP across rounds and Google region matching IP intelligence country. | Fails closed (`REJECT` / `action: reject`). |
| **Gemini** | Passes API, `/app` web check, feature flag, and OAuth reachability with no regional block; all observed countries must be allowed. | Clean Google Search, consistent and stable exit IP, clean IPv6, and non-conflicting Google region signals. | Fails closed (`REJECT` / `action: reject`). |
| **Google** | Candidate node reaches Google over HTTPS. | Clean Google Search and exit IP consensus. | Fails closed (`REJECT` / `action: reject`). |

## Mainland China routing architecture

| Traffic Category | Default Routing Policy |
| --- | --- |
| **LAN & Mainland Direct** | Private CIDRs, `LAN`, and `geosite:cn` match early and route to `国内直连` (`DIRECT`); `geoip:cn` catches remaining domestic IP traffic after all service rules. |
| **Microsoft & Apple** | Mainland subsets (`microsoft@cn`, `apple@cn`) and explicit `.cn` / `.com.cn` endpoints stay `国内直连`; global endpoints route through dedicated `微软` and `Apple` groups. |
| **Android Push (FCM)** | `googlefcm`, `fcm.googleapis.com`, and `mtalk` persistent endpoints match `FCM` before broad Google rules, defaulting to `国内直连` and switchable in the client. |
| **International Developer & AI Services** | Strictly ordered: WorkBuddy / CodeBuddy and dedicated AI services (`AI-Other`) -> `AntiGravity` -> `Gemini` -> `Claude` -> `GPT` -> `Linux.do` / `Meta` / `YouTube` / `Google` / `Telegram` / `GitHub`. Unmatched overseas traffic enters `漏网之鱼` (never leaks to `DIRECT`). |

See [Mihomo builder](server/src/groups.mjs), [sing-box builder](server/src/singbox.mjs), and [routing sources](server/RULE-SOURCES.md).

## Residential egress and IP screening

Residential egress is optional. The repository contains a configuration template, not a working exit list. Each operator supplies their own exits and credentials through the `GNS_RESIDENTIAL_JSON` GitHub Actions secret; never commit real proxy credentials, fixed exit addresses, or private profile URLs.

For each configured exit, CI checks the actual egress IP and probes three independent targets: an IP echo endpoint, a neutral HTTPS status endpoint, and a public API response body. By default, at least two targets must pass. If `expected_ip` is configured, the observed IP must match it. Probe concurrency and retries are bounded to avoid overwhelming gateways.

Purity screening combines locally downloaded, checksum-verified datasets—[OpenASN](https://github.com/openasn/openasn), [open-anonymous-ip](https://github.com/davidscarth/open-anonymous-ip), and [Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data)—with PTR and ASN/organization evidence. Hosting, public proxy, VPN, Tor, residential-proxy, CDN/anycast, and data-center signals are penalized or excluded. Standard exits are ranked by purity, then latency, deduplicated by observed egress IP, and limited by `standard_max_exits` (default `5`). Fixed premium exits remain governed by the operator's own configuration and are not counted against the standard limit.

These are evidence-based heuristics, not a guarantee that an IP is permanently residential or reputation-clean. A single `residential` label does not override conflicting ASN, PTR, or proxy-database evidence. Dataset versions and checksums are maintained in the [deployment workflow](.github/workflows/deploy-gns-container.yml).

### Use your own fork

1. Fork this repository and configure deployment secrets for your own source feeds, worker, and authentication tokens.
2. Copy [the residential example](server/config/residential.example.json) into your private configuration; replace every example endpoint and credential with values you control.
3. Store the complete residential JSON as `GNS_RESIDENTIAL_JSON` in your fork's Actions secrets. Do not commit the populated file.
4. Run the workflow and inspect its probe report before distributing generated subscriptions.

The project does not require or publish the maintainer's local node pool. Each fork supplies and tests its own sources and residential exits.

## Free-node pool and screening

The free-node pool is an optional, fully separate subscription. It pulls public free feeds, screens them in CI and publishes a second profile. It shares no source, no token, no group and no rule with the residential subscription, and it never influences the residential exit selection.

The pipeline runs in four stages:

1. **Collect.** Public feeds are fetched and parsed. Each source is capped by `per_source_limit`, and duplicates across feeds are dropped by HMAC fingerprint. Subscription metadata labels such as remaining traffic, reset date and plan expiry are discarded.
2. **Health screen.** The Mihomo delay API tests candidates concurrently under a bounded size and time budget. Only survivors enter the pool.
3. **Detailed probe.** Each worker owns its own Mihomo process and select group, so the observed egress IP always belongs to the node under test. Three independent targets are probed concurrently: an IP echo endpoint, a neutral HTTPS status endpoint, and a public API response body. At least two must pass.
4. **Rank and publish.** Purity scoring reuses the same offline datasets and PTR/ASN evidence as the residential path. Nodes are ranked by purity, then connectivity, then latency, and published under a separate profile.

A free public node is datacenter-hosted by nature, so a datacenter ASN or a public-proxy listing is a **ranking signal**, not an automatic rejection. Tor exit nodes, tagged residential proxies and CDN/anycast ranges are excluded outright. Because free feeds publish many aliases for the same endpoint, a shared egress IP is penalised logarithmically rather than linearly, and `max_per_egress` allows several nodes per exit. The first selection pass takes one node per distinct egress IP so the published set covers as many distinct exits as possible.

Configuration lives in `server/config/free-pool.example.json` and is supplied through the `GNS_FREE_POOL_JSON` secret. The free-pool step is non-fatal by design: public feed availability is outside this project's control, so a failure warns and leaves the residential subscription untouched.

## Cloud refresh & verification

GitHub Actions runs a scheduled full probe every 30 minutes (`00` and `30` minutes past every hour) on Ubuntu with Node.js 24, Linux `mihomo`, and Linux `sing-box`:

1. Fetches private upstream sources from Secrets and normalizes/deduplicates candidate nodes via HMAC fingerprints.
2. Probes egress IP, ASN/facility metadata, and all service quality gates.
3. Compiles both Mihomo YAML and sing-box 1.12+ JSON, runs structural audits plus native `mihomo -t` and `sing-box check`.
4. Publishes verified artifacts to Cloudflare Workers.

To run the local contract test suite (Node.js 24):

```bash
cd server && npm ci && node --test
```

## Operator configuration

| Store | Names | Purpose |
| --- | --- | --- |
| GitHub Actions Secrets | `GNS_SOURCES_JSON` | Private upstream subscription and self-hosted node definitions (non-empty `sources` array). |
| GitHub Actions Secrets | `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` | Deploy the edge Worker and synchronize runtime secrets. |
| GitHub Actions Secrets | `GNS_EXTERNAL_URL`, `GNS_WORKER_ROUTE`, `GNS_WORKER_ZONE` | Private Worker URL, route pattern, and Cloudflare zone. |
| GitHub Actions Secrets | `GNS_TOKEN`, `GNS_ADMIN_TOKEN` | Authentication tokens for `/sub`, `/singbox`, `/status`, and `/admin/nodes`. |
| Optional Secrets | `GNS_AI_STUDIO_API_KEY`, `GNS_ANTIGRAVITY_TOKEN` | Enable authenticated AI Studio and AntiGravity checks. |

The tracked [sources.json](server/config/sources.json) is an empty template. Keep upstream credentials and personal profile URLs strictly private.

## Compliance & usage statement

This project is an open-source network engineering and multi-protocol routing orchestration tool intended solely for lawful network quality measurement, cross-border academic research, and enterprise/developer multi-cloud connectivity optimization. Users are responsible for complying with applicable local laws, regulations, and service terms.
