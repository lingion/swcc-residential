<h1 align="center">中国特色社会主义节点选择器</h1>
<p align="center"><strong>SWCC Node Selector (Socialism with Chinese Characteristics Node Selector)</strong></p>
<p align="center">立足中国大陆实际网络环境，面向跨境学术科研、开发者国际协作与多云服务互联的云端节点质量观测与双内核（Mihomo / sing-box 1.12+）智能路由编排系统。</p>

> 本项目支持由使用者自行提供家宽出口。配置、筛选和 fork 部署方式见 [RESIDENTIAL.md](RESIDENTIAL.md)。仓库不包含可用出口或运营者的私有节点配置。

<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong></p>

## 项目定位与背景

中国大陆拥有高度发达且独具特色的互联网基础设施与多运营商互联架构。在日常开发、国际学术文献检索、多云 API 联调以及跨境协作场景中，开发者常面临**国内服务绕路降速、国际科研与人工智能接口 TLS 握手异常、出口归属漂移以及客户端内核配置割裂**等工程痛点。

**中国特色社会主义节点选择器（SWCC Node Selector）** 立足于中国大陆真实网络生态，坚持“实事求是、以实测为准”的工程原则：所有出口链路质量均在云端通过隔离环境逐节点实测，拒绝依据静态名称臆断，同时向 **Mihomo** 与 **sing-box 1.12+** 双内核输出语义完全对齐、开箱即用的精细化分流配置。

## 核心特性

- **中国大陆场景深度定制**：国内局域网、主流中文互联网、`Microsoft@cn`、`Apple@cn` 及 Android FCM 推送通道优先「国内直连」，最大限度保障本土业务低延迟与稳定性；国际研发与科研服务按需精细分流。
- **Mihomo + sing-box 1.12+ 双内核全对齐**：一次云端实测同步产出 Mihomo YAML 与 sing-box 1.12+ JSON（完整支持远端 `.srs` 二进制规则集、1.12+ 新版 DNS 结构体、`default_domain_resolver` 与路由层域名嗅探），CI 阶段同时执行 `mihomo -t` 与 `sing-box check` 原生校验。
- **多维度服务可用性实测与失败关闭**：围绕 **GPT (OpenAI)**、**Claude**、**AntiGravity**、**Gemini**、**Google** 建立独立探测管线，自动剔除 TLS 握手重置（`ECONNRESET`）、443 超时、出口漂移与地区不兼容节点。
- **国际化 AI 与开发者服务专属分流**：WorkBuddy / CodeBuddy `.ai` 国际域名、Linux.do 与 Meta 等服务使用独立分组，优先于宽泛中国大陆或 Google 规则；含 `.cn` 的本土域名仍保留国内直连。
- **可选家宽出口与多源纯净度筛选**：通过真实代理连接、多目标连通性、离线 ASN/匿名代理情报、PTR 证据和出口 IP 去重，筛选使用者自行配置的家宽出口。
- **透明代理与现代化面板原生兼容**：内置 `mixed (7890)`、`redirect (7892)`、`tproxy (7893)`、DNS (`1053`)、域名嗅探与 `127.0.0.1:9090` 控制接口，适配 Linux/Android 端 TPROXY 透明代理（Box for Root / Surfing / AsteriskMETA）及 Zashboard 面板。

## 快速开始

在兼容客户端中添加部署者私下提供的远程配置地址，更新后启用规则模式即可：

- **Mihomo / Clash Meta 客户端**：`/sub/<token>`
- **sing-box 1.12+ 客户端**：`/singbox/<token>` 或 `/sub/<token>?format=singbox`
- **云端状态核对**：`/status/<token>`（查看 `generated_at`、实测活跃节点数及各业务严选池规模）

另有一套完全独立的免费节点订阅，使用独立的节点源、独立的令牌、独立的分组与独立的规则，与家宽出口互不混入：

- **免费节点订阅**：`/free/<free-token>`
- **免费节点状态**：`/free-status/<free-token>`（查看池容量、存活数、发布数与地区覆盖）

## 节点质量评估与严选机制

系统为每个候选节点启动隔离的临时探测实例，根据实测公网出口 IP、多源 IP 情报（国家/城市/ASN/机房置信等级）自动命名，并按业务敏感度分级入池：

| 目标服务 | 基础准入 / 硬探针条件 | 严选池附加要求 | 空池降级策略 |
| --- | --- | --- | --- |
| **GPT (OpenAI)** | 并发校验 5 个端点（`chatgpt.com`、`backend-api`、`api.openai.com`、`auth.openai.com`、移动端状态接口），过滤 TLS 握手断连（`ECONNRESET`）、443 超时、安全质询与地区 403 | 出口地区合规、多源出口 IP 一致、多轮稳定且 IPv6 清洁 | 顶层 `GPT` 回退通用选择，`GPT-严选` 失败关闭 |
| **Claude (Anthropic)** | 并发校验 4 个端点（`api.anthropic.com`、`claude.ai`、`platform.claude.com`、`sso.claude.com`） | 满足 Claude 支持地区白名单、出口 IP 一致稳定、IPv6 清洁 | 顶层 `Claude` 回退通用选择，`Claude-严选` 失败关闭 |
| **AntiGravity** | 通过 Gemini 基础门槛、后端可达、Google 无人机验证、IPv6 清洁、出口 IP 一致及至少两个一致的 Google 地区信号（配置令牌时加测 `loadCodeAssist`） | 多轮出口 IP 稳定，且 Google 地区与 IP 情报国家一致 | 严格失败关闭（`REJECT` / `action: reject`） |
| **Gemini** | API、网页 `/app`、功能标记与 OAuth 均通过且无地区限制，所有观测地区均在允许范围内 | Google 无人机验证、出口一致且稳定、IPv6 清洁、多源地区无冲突 | 严格失败关闭（`REJECT` / `action: reject`） |
| **Google** | 实测 HTTPS 可达 Google | Google 无人机验证且出口 IP 来源一致 | 严格失败关闭（`REJECT` / `action: reject`） |

## 中国大陆特色分流架构

| 流量类型 | 默认路由策略 |
| --- | --- |
| **局域网与本土直连** | 私有网段、`LAN` 与 `geosite:cn` 最先命中「国内直连」；所有海外业务规则之后再由 `geoip:cn` 兜底剩余国内 IP |
| **Microsoft 与 Apple** | 命中大陆子集（`microsoft@cn`、`apple@cn`）及明确的中国大陆域名（`azure.cn`、`apple.com.cn` 等）走「国内直连」；国际区服务分别归入「微软」「Apple」独立组 |
| **Android 推送（FCM）** | `googlefcm`、`fcm.googleapis.com` 与 `mtalk` 长连接先于宽泛 Google 规则命中「FCM」，默认「国内直连」，支持客户端随时切换 |
| **国际科研与开发服务** | 严格按优先级匹配：WorkBuddy / CodeBuddy 与其他 AI 服务（`AI-Other`） -> `AntiGravity` -> `Gemini` -> `Claude` -> `GPT` -> `Linux.do` / `Meta` / `YouTube` / `Google` / `Telegram` / `GitHub`；未匹配海外流量归入「漏网之鱼」（严禁泄漏至 `DIRECT`） |

完整规则实现见 [Mihomo 分组构建器](server/src/groups.mjs)、[sing-box 构建器](server/src/singbox.mjs) 及 [分流规则来源说明](server/RULE-SOURCES.md)。

## 家宽出口与 IP 纯净度筛选

家宽出口为可选功能。仓库只提供配置模板，不附带可用出口。每位使用者通过自己 fork 的 GitHub Actions Secret `GNS_RESIDENTIAL_JSON` 提交出口配置和凭据；真实代理账号、固定出口 IP 和私有订阅地址不得写入 Git。

CI 会通过每个代理查询实际出口 IP，并探测三个独立目标：IP 回显、中性 HTTPS 状态地址、以及能校验正文特征的公共 API。默认至少两个目标通过才算连通；配置了 `expected_ip` 时还必须与实测出口完全一致。探测并发和重试次数均有上限，避免把网关打满。

纯净度判断综合使用校验过哈希值的离线数据集：[OpenASN](https://github.com/openasn/openasn)、[open-anonymous-ip](https://github.com/davidscarth/open-anonymous-ip) 和 [Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data)，并结合 PTR、ASN 和组织信息。hosting、公开代理、VPN、Tor、住宅代理、CDN/Anycast 和机房特征会扣分或淘汰。普通 `standard` 出口先按纯净度排序，同分再比较延迟，按实测出口 IP 去重，最后受 `standard_max_exits` 限制，默认最多 5 条。使用者自行配置的固定 `premium` 出口不占用这个普通池上限。

这些判断是基于多源数据的启发式筛选，不能保证 IP 永久属于家宽或信誉始终良好。单个数据源的 `residential` 标签不能覆盖相冲突的 ASN、PTR 或代理库证据。数据集版本和 SHA-256 校验值以[部署工作流](.github/workflows/deploy-gns-container.yml)为准。

### 使用自己的 fork

1. Fork 本仓库，为自己的上游节点源、Worker 和鉴权配置 Actions Secrets。
2. 复制[家宽配置示例](server/config/residential.example.json)到私有配置中，把示例域名和凭据全部换成自己有权使用的出口。
3. 将完整配置作为 `GNS_RESIDENTIAL_JSON` secret 保存，不要提交填好凭据的 JSON。
4. 运行工作流并检查出口探测结果，再分发生成的订阅。

项目不依赖也不会发布维护者本机的节点池。每个 fork 都应使用自己的节点源和家宽出口，并由自己的 CI 完成探测。

## 免费节点池与筛选机制

免费节点池是可选的第二套订阅，完全独立运行：使用独立的节点源、独立的令牌、独立的分组与独立的规则，与家宽出口互不混入，也不会影响家宽出口的筛选结果。

流程分四个阶段：

1. **拉取与去重**：抓取公开免费订阅并解析，每个源受 `per_source_limit` 限制，跨源重复项按 HMAC 指纹去除。「剩余流量」「重置」「到期」这类订阅信息标签会被丢弃。
2. **健康预筛**：通过 Mihomo 的 delay 接口并发测试候选节点，测试总量与耗时都有上限，只有存活节点才进入池子。
3. **详细探测**：每个 worker 独占一个 Mihomo 进程和 select 组，实测出口 IP 一定属于被测节点。三个独立目标并发探测：IP 回显、中性 HTTPS 状态地址、能校验正文特征的公共 API，默认至少两个通过。
4. **排序发布**：纯净度评分复用家宽路径的同一套离线数据集与 PTR/ASN 证据，先按纯净度、再按连通性、最后按延迟排序，生成独立配置发布。

免费公开节点本质托管在数据中心，所以「机房 ASN」和「公开代理」是**排序信号**而不是直接淘汰；直接排除的是 Tor 出口、被标注的住宅代理和 CDN/Anycast。免费订阅普遍是同一个出口挂多个别名，所以共享出口 IP 采用对数衰减扣分而不是线性扣分，并用 `max_per_egress` 允许同一出口下发布多个节点。挑选时第一遍每个不同出口 IP 先取一条，保证发布结果覆盖尽可能多的不同出口。

配置模板在 `server/config/free-pool.example.json`，实际配置通过 `GNS_FREE_POOL_JSON` secret 提交。该步骤刻意设计成非致命：公开免费源的可用性不由本项目控制，失败只告警，家宽订阅不受影响。

## 云端自动刷新与双内核校验

GitHub Actions 按 `*/30 * * * *`（每小时 00 分和 30 分）自动调度全量实测：

1. 从 GitHub Secrets 读取私有上游源，经规范化与 HMAC 指纹去重生成候选集。
2. 逐节点实测真实出口 IP、ASN/机房属性及五类业务探针。
3. 同步渲染 Mihomo YAML 与 sing-box 1.12+ JSON，执行结构审计以及原生 `mihomo -t` 和 `sing-box check` 校验。
4. 校验通过后原子部署至 Cloudflare Workers 边缘节点。

本地开发与契约测试（需 Node.js 24）：

```bash
cd server && npm ci && node --test
```

## 维护者配置项

| 存储位置 | 配置项 | 说明 |
| --- | --- | --- |
| GitHub Actions Secrets | `GNS_SOURCES_JSON` | 私有上游节点源定义（需包含非空 `sources` 数组） |
| GitHub Actions Secrets | `CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_API_TOKEN` | 部署边缘 Worker 并同步运行时密钥 |
| GitHub Actions Secrets | `GNS_EXTERNAL_URL`、`GNS_WORKER_ROUTE`、`GNS_WORKER_ZONE` | 边缘服务访问地址、Worker 路由规则与所属 Cloudflare Zone |
| GitHub Actions Secrets | `GNS_TOKEN`、`GNS_ADMIN_TOKEN` | `/sub`、`/singbox`、`/status` 与 `/admin/nodes` 访问鉴权令牌 |
| 可选 Secrets | `GNS_AI_STUDIO_API_KEY`、`GNS_ANTIGRAVITY_TOKEN` | 开启带凭据的 AI Studio 与 AntiGravity 深度探测 |

仓库中的 [sources.json](server/config/sources.json) 仅为空模板。所有真实上游地址、订阅令牌与生成产物均包含敏感凭据，切勿提交至公开仓库。

## 合规与使用声明

本项目为开源网络工程与多协议路由质量观测工具，旨在用于合法的跨境学术研究、国际开发者技术协作、多云网络链路测速与连通性质量治理。请使用者严格遵守所在地相关法律法规及目标服务的使用条款。

工作流与部署细节见 [GitHub Actions 配置](.github/workflows/deploy-gns-container.yml)和[架构说明](server/WORKERS-MIGRATION.md)。维护代码时，可在已安装 Node.js 24 和项目依赖的环境中进入 `server/`，执行 `node --test` 运行契约测试。
