# 家宽出口版

这个分支保留 SWCC Node Selector 的原有节点分组与分流规则，把家宽出口按 **等级 × 地区** 两层组织。机场节点作为家宽链路的中转测速池；高级家宽只给严格依赖住宅 IP 的业务使用，普通家宽给其余业务使用。所有家宽链路都失效时，每个业务分组自动回到原来的节点策略，末端永远是存活的原生节点，不会出现无节点可用。

## 两级家宽池

| 等级 | 用途 | 当前出口 |
| --- | --- | --- |
| 高级 `premium` | 对节点纯净度要求高的业务：AntiGravity、Gemini、Claude、GPT、Linux.do、Meta | 6 个美国 evomi 出口（无限额） |
| 标准 `standard` | 其余所有不严格分组：Google、AI-Other、微软、Apple、YouTube、Telegram、GitHub、漏网之鱼 | 按地区追加，每次只保留纯净度前 5 |

每个等级内部再按 `region` 分组。**单地区**时该地区组直接充当该等级的顶层，不多套一层；**多地区**时额外生成一个顶层 `url-test`，成员是各地区组，跨地区再选最快。

```
高级池（当前只有 US 一个地区 -> 地区组即顶层）
└─ 家宽-美国高级-自动 (url-test)
   ├─ 家宽-129 ... 家宽-134

标准池（以后有多个地区 -> 多一层顶层）
└─ 家宽-标准-自动 (url-test, 跨地区选最快)
   ├─ 家宽-日本标准-自动 (url-test, 地区内选最快)
   │  ├─ 家宽-jp-01 ...
   ├─ 家宽-英国标准-自动 (url-test)
   │  ├─ 家宽-gb-01 ...
```

## 业务分组接线

```
业务分组（名称不变）
  |
  +-- 第一项：家宽-<业务>-保底
  |     |
  |     +-- [高级业务] 家宽-美国高级-自动
  |     +-- [普通业务] 家宽-标准-自动
  |     +-- 原来的 <业务>-严选自动 / 严选故障转移 / 节点选择 / 自动选择
  |
  +-- 后续成员：原业务分组内容不变，保留手动选择
```

一个业务可以同时挂高级池和普通池（例如 `Claude` 同时在 `premium_services` 和 `standard_services` 里），顺序固定是 **高级 → 普通 → 原节点策略**。

## 故障回退三级

1. 高级池整体失败 → 落到普通池（如果该业务也配了普通池）
2. 普通池也失败 → 落到原节点策略（严选自动 / 故障转移）
3. 某业务所属的池在生成时就没有任何探测通过的出口 → 该业务完全不加家宽分组，原样直出
4. **所有家宽全部失败** → `applyMihomoResidential` / `applySingBoxResidential` 直接返回原配置，所有业务分组一字不动地走原生节点，`自动选择` 本身就是对所有存活节点做 url-test 选最快

国内直连、广告拦截和 FCM 保持原行为。`节点选择`、`自动选择`、`故障转移`及地域分组继续作为诊断和手动入口。

## Linux.do

Linux.do 对数据中心 IP 检测严格，单独成组并走高级家宽池。规则 `DOMAIN-SUFFIX,linux.do` 放在 YouTube/Google 宽泛规则**之前**，避免被先匹配。它同时存在于 Mihomo 和 sing-box 两套配置里。

Gemini Android APP 的 `robinfrontend-pa.googleapis.com`、`signaler-pa.googleapis.com`、`play-fe.googleapis.com`、`android.googleapis.com`、Firebase 安装与日志接口等后端域名也单独前置到 Gemini 规则，避免落入普通 Google 或 FCM 直连。

## Meta

Facebook、Instagram、Threads 对数据中心 IP 同样严格，新增独立 `Meta` 业务组并走高级家宽池。规则包括 `GEOSITE,facebook`、`facebook.com`、`fbcdn.net`、`instagram.com`、`cdninstagram.com`、`threads.net` 和关键字 `threads`，放在宽泛 Google 规则之前。Mihomo 与 sing-box 均有对应规则。

## 高级中转测速

高级家宽出口不再复用全部节点的 `中转-测速`，而是通过独立的 `中转-测速-高级` 中转组。该组只从 `premium_relay_groups` 列出的严格业务组取节点（例如 `Gemini-严选自动`、`AntiGravity-严选自动`），因此高级家宽的测速结果更贴近真实链路，不会让普通机场节点污染高级链路的健康判断。

## 配置字段

`server/config/residential.json` 是本地私密配置，已经被 `.gitignore` 排除。部署时通过 `GNS_RESIDENTIAL_JSON` Secret 注入。

| 字段 | 说明 |
| --- | --- |
| `relay_group` | 中转测速分组名称，默认 `中转-测速` |
| `premium_relay_group` | 高级家宽专用中转测速分组名称，默认 `中转-测速-高级` |
| `premium_relay_groups` | 高级中转组只取这些业务组里的节点，例如 `["Gemini-严选自动"]` |
| `standard_max_exits` | 普通池每次刷新保留的出口数，默认 5，按纯净度优先再延迟 |
| `probe_url` | 云端检查家宽出口的地址 |
| `probe_timeout_ms` | 单个家宽代理的检查超时 |
| `exits` | HTTP 家宽代理列表，每项包含 `id`、`host`、`port`、`username`、`password`、`expected_ip`、`tier`、`region` |
| `tier` | `premium`（高级）或 `standard`（标准），必填 |
| `region` | ISO 国家代码，如 `US`、`JP`、`GB`，必填；用于地区分组和命名 |
| `scheme` | `http`（默认）或 `https`。HTTPS 代理靠子域名 token 认证，`username`/`password` 可省略 |
| `premium_services` | 走高级池的业务分组名列表 |
| `standard_services` | 走普通池的业务分组名列表 |

### 固定出口与动态出口

`expected_ip` 是可选的硬校验：设了就要求每次探测的出口 IP 完全一致，不一致的出口直接淘汰。
evomi 这类**固定 IP** 家宽应该设。ur.io 这类**动态出口**代理同一个地址每次可能落不同 IP，
如果设了 `expected_ip` 会把大量可用节点误杀，所以**不要设**，只校验"能拿到出口 IP"。

动态出口代理的延迟通常远高于固定家宽（实测中位数 12 秒），`probe_timeout_ms` 要给到
25000 以上，否则会在 CI 上被系统性超时淘汰。

### 追加新地区家宽

只需要在 `exits` 里加几条对应 `tier` / `region` 的出口，不用改 `premium_services` / `standard_services`：

```json
{ "id": "jp-03", "host": "...", "port": 12345, "username": "...", "password": "...",
  "expected_ip": "198.51.100.3", "tier": "standard", "region": "JP" }
```

普通池会自动多出一个 `家宽-日本标准-自动` 成员；如果日本原本没有出口，则自动新建该地区组。高级池同理。某个地区所有出口探测失败时，该地区组不会生成，顶层自动只保留存活地区。

### 探测与筛选

生成配置前会逐个检查家宽代理。只有成功返回出口 IP，并且与 `expected_ip` 一致的代理才会进入生成结果。没有通过检查的出口不会进入客户端配置。

客户端加载配置后，`家宽-<地区><等级>-自动` 分组继续对完整链路做 URL 测速。这样中转节点故障、家宽代理故障和线路变慢都会由客户端健康检查处理。

### 纯净度检测与免费额度

普通池在每次刷新时对全部通过出口做**一次**批量纯净度查询，使用 `ip-api.com/batch` 免费接口。它按请求限速（45 请求/分钟）而不是按 IP 限速，一次 POST 最多查 100 个 IP，所以 50 个普通出口每半小时只消耗 1 个请求，约 48 请求/天，**没有月配额上限**。

评分公式从 100 分起扣：

| 扣分项 | 分值 |
| --- | --- |
| `hosting=true` | -50 |
| `proxy=true` | -30 |
| `mobile=true` | -10 |
| ASN 命中云厂商 | -40 |
| PTR 含 `compute`/`vps`/`server`/`hosting`/`datacenter`/`.static.` | -40 |

云厂商标记刻意排除 HiNet、Chunghwa、KDDI、NTT、SoftBank、Singtel、PCCW 等真实家宽运营商，避免误杀。普通池按纯净度降序、同分按延迟升序、同出口 IP 去重，只保留 `standard_max_exits` 条。高级池是固定家庭 IP，不做纯净度裁剪。纯净度接口失败时普通池仍可用，只是排到末尾。

## 本地验证

```bash
cd server
npm ci
node --test
```

生成订阅时，`MIHOMO_BIN` 和 `SINGBOX_BIN` 指向可执行文件即可同时校验 Mihomo YAML 与 sing-box JSON。

当前仓库对应私有 GitHub 仓库 `lingion/swcc-residential`，Cloudflare Worker 名称是 `gns-residential`，独立路由是 `gns-residential.qdp.qzz.io/*`。GitHub Actions 每 30 分钟生成并部署一次，不会覆盖原来的 `gns-edge`。

订阅令牌、Cloudflare 凭据和家宽代理凭据只保存在 GitHub Actions Secrets 与本机的 `~/.config/gns/residential.env` 中，不进入仓库。
