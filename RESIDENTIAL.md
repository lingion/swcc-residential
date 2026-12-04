# 家宽出口接入

家宽出口是 SWCC Node Selector 的可选输入。项目不提供代理账号、出口 IP、凭据或共享节点池。每位使用者都要给自己的部署配置可合法使用的出口。
家宽链路的中转节点只负责连接住宅网关，业务的最终出口由家宽组决定。配置中指定的住宅业务不会把原生机场节点作为家宽故障回落路径。

系统按 `tier`（等级）和 `region`（地区）组织出口：

| 等级 | 用途 | 筛选方式 |
|---|---|---|
| `premium` | 使用者自行挑选、对 IP 要求严格的固定出口 | 通过连通性和 `expected_ip` 校验后保留；不受 `standard_max_exits` 限制，也不参与动态池纯净度排序。只配置自己独立确认可信的出口。 |
| `standard` | 动态出口或较大的候选池 | 经探活和纯净度筛选，按质量排序、按实际出口 IP 去重，最后受 `standard_max_exits` 限制，默认最多 5 条。 |

`premium` / `standard` 由使用者在配置中指定，不根据供应商名称或代理自身的标签推断。

## 分组结构

出口先按等级、再按地区分组。只有一个地区时，该地区组可以直接作为等级顶层组；存在多个地区时，生成跨地区 `url-test` 组，各地区内部再独立测速。

```text
单地区
└─ 等级组
   └─ 出口

多地区
└─ 等级自动选择组（跨地区测速）
   ├─ 地区 A 组（地区内测速）
   │  └─ 地区 A 出口
   └─ 地区 B 组（地区内测速）
      └─ 地区 B 出口
```

## 业务路由与回退

使用者通过 `premium_services` 和 `standard_services` 指定业务使用哪些等级。一个业务可以同时使用两级出口，生成配置时按以下顺序回退：

1. 已配置且可用的 `premium` 组。
2. 已配置且可用的 `standard` 组。
3. 如果已配置的家宽等级都没有可用出口，该业务改为 `REJECT` / `action: reject`，不回落到原有节点选择策略。

如果所有家宽出口都没有通过探测，已配置家宽业务统一失败关闭；未加入住宅服务清单的手动诊断组保持原样。国内直连、广告拦截和未加入住宅服务清单的 FCM 路由不依赖家宽出口。需要排在宽泛规则前的业务规则，应以 Mihomo 和 sing-box 构建器中的实际顺序为准。

## 配置

仓库中的 [`server/config/residential.example.json`](server/config/residential.example.json) 是模板。填入真实出口后的完整配置通过 GitHub Actions Secret `GNS_RESIDENTIAL_JSON` 注入。不要把真实端点、账号密码、固定 IP 或私有订阅地址提交到仓库。

| 字段 | 作用 |
|---|---|
| `enabled` | 启用或关闭家宽出口。 |
| `relay_group` | 普通出口链路的中转测速组。 |
| `premium_relay_group` | 高级出口专用的中转测速组。 |
| `premium_relay_groups` | 允许为高级链路提供中转节点的业务组。 |
| `standard_max_exits` | 每次生成配置时最多保留的标准出口数量，默认 `5`。 |
| `probe_url` | 获取实际出口 IP 的地址。 |
| `probe_timeout_ms` | 单个探测目标的代理超时，默认 `15000` 毫秒。 |
| `connectivity_min_targets` | 必须通过的连通性目标数，默认 `2`。 |
| `exits` | 使用者自行提供的代理定义。 |
| `premium_services` | 使用高级出口的业务组。 |
| `standard_services` | 使用标准出口的业务组。 |

每条出口配置需要 `id`、`host`、`port`、`tier` 和 `region`。根据代理协议可能还需要用户名和密码。`scheme` 支持 `http` 或 `https`；认证方式应遵循你所使用代理的文档。不要把可用凭据粘贴到 issue、示例或提交记录中。

`expected_ip` 可选。配置后会成为硬校验：实测出口 IP 不一致，该出口就会被拒绝。稳定固定出口可以填写；动态出口每轮可能变化，应留空，由 CI 读取当次实际出口。
Gemini Android APP 的专用后端域名，以及 Antigravity 的 `aicode.googleapis.com`、`jetski-webchannel.googleapis.com`、`optimizationguide-pa.googleapis.com`、`signaler-pa.clients6.google.com` 等辅助域名，会在宽泛 Google 或 FCM 规则之前匹配对应业务服务；启用住宅服务时因此进入对应家宽组。

## 连通性探测

生成客户端配置前，CI 会通过每条代理探测默认的三个目标：

1. IP 回显地址，响应必须包含有效的公网 IP。
2. 中性 HTTPS 状态地址，响应状态码必须符合预期。
3. 可检查正文特征的公共 API。

默认至少两个目标通过才算可用，同时必须取得出口 IP。若配置了 `expected_ip`，实际值必须完全匹配。仅建立 TCP 连接不能证明代理可用。

默认并发上限为 8，每条出口最多尝试 3 次。这样可以降低首次握手延迟造成的误淘汰，也不会并发压垮代理网关。探测失败的出口不会进入生成配置。

## 纯净度与代理风险筛选

连通性与 IP 信誉是两件事。能通过代理访问外网，只能说明链路可用，不能证明出口是家宽或适合敏感业务。

`standard` 池会把本地加载、经过校验的社区数据集与 PTR、ASN/组织信息合并判断：

- [OpenASN](https://github.com/openasn/openasn)：ASN 和网络类别数据。
- [open-anonymous-ip](https://github.com/davidscarth/open-anonymous-ip)：hosting、公开代理、VPN、Tor 和住宅代理标记。
- [Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data)：合并代理、Tor、Private Relay 和 CDN 等数据。
- PTR 反查与 ASN/组织名称：补充网络归属和反向域名证据。

数据库版本和 SHA-256 校验值记录在[部署工作流](.github/workflows/deploy-gns-container.yml)。查询失败或缺少数据不能当成“纯净”的正面证据。

当前评分从 100 分起算：

| 证据 | 处理方式 |
|---|---|
| 住宅代理、VPN、Tor 或 CDN/Anycast 标记 | 分数置为 `0`。 |
| hosting 标记 | 扣 `50` 分。 |
| 公开代理标记 | 扣 `30` 分。 |
| 移动网络标记 | 扣 `10` 分。 |
| 命中已识别的数据中心 ASN 或组织 | 分数置为 `0`。 |
| PTR 含 `compute`、`vps`、`server`、`hosting` 或 `datacenter` | 分数置为 `0`。 |
| PTR 含 `.static.` | 分数最高为 `50`。 |
| 没有可用 ASN/组织和 PTR 信息 | 扣 `50` 分。 |
| 多条配置出口共用一个实测 IP | 每个重复出口再扣 `20` 分，最多扣 `40`。 |

标准池会排除明确命中 hosting、proxy、mobile、住宅代理、VPN、Tor、CDN/Anycast、数据中心 ASN 或数据中心 PTR 的出口。剩余出口先按纯净度分数从高到低排序，再按探测延迟从低到高排序；同一实测出口 IP 只保留一条，最后截取 `standard_max_exits` 条。

这些规则是偏保守的启发式判断，不是永久信誉保证。数据库可能缺失或相互矛盾；单一的 `residential` 标签不能推翻相冲突的 PTR、ASN、hosting 或代理证据。使用者应查看 CI 探测结果，并自行决定是否接受候选出口。

## 部署自己的 fork

1. Fork 本仓库，并为自己的部署配置 GitHub Actions。
2. 以 `server/config/residential.example.json` 为起点，把示例端点和凭据换成自己拥有或获准使用的出口。
3. 将填好的 JSON 作为 `GNS_RESIDENTIAL_JSON` Actions Secret；其他上游源、部署地址和鉴权项也应配置为自己的 Secret。
4. 上游来源和部署凭据留在 Actions Secrets，不提交填好的配置或生成订阅。
5. 运行工作流，检查出口探测结果后再分发订阅。

每个 fork 管理自己的出口清单和 CI 输入。本项目不依赖或发布维护者的本机节点池、代理凭据或个人订阅。

## 本地测试

安装 Node.js 24 后，在仓库根目录运行：

```bash
cd server
npm ci
node --test
```

生成配置还需要 `GNS_RESIDENTIAL_JSON` 以及部署工作流指定的离线情报数据库。Mihomo 和 sing-box 原生校验所需二进制由 CI 工作流下载，或通过相应环境变量指定。
