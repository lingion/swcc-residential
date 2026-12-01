# 家宽出口版

这个分支保留 SWCC Node Selector 的原有节点分组与分流规则，把机场节点降级为中转测速池，最终出口改为配置中的 HTTP 家宽代理。所有家宽链路失效时，业务分组自动回到原来的节点策略。

## 链路结构

```
客户端
  |
  v
业务顶层分组（名称不变）
  |
  +-- 第一项：家宽-<业务>-保底（自动故障转移）
  |     |
  |     +-- 家宽-<业务>（按链路延迟测速）
  |     |     |
  |     |     +-- 家宽-xx（HTTP 代理，dialer-proxy = 中转-测速）
  |     |           |
  |     |           +-- 中转-测速（原有节点逐个测速）
  |     |           +-- 家宽 HTTP 代理
  |     |
  |     +-- 原来的 <业务>-严选自动、<业务>-严选故障转移、节点选择等
  |
  +-- 后续成员：原来的业务分组，保留手动选择能力
```

因此默认路径是“原有中转节点到固定家宽出口”，不是“原有节点直接出站”。家宽全部不可用时，`家宽-<业务>-保底` 会继续检查后面的原有分组并自动切换。

## 分组映射

当前六个出口按下面的方式分配，配置在 `server/config/residential.json`：

| 业务分组 | 家宽出口 |
| --- | --- |
| AntiGravity、Gemini | 129 |
| Google、AI-Other | 132 |
| Claude | 131 |
| GPT | 130 |
| 微软、Apple | 133 |
| YouTube、Telegram、GitHub、漏网之鱼 | 134 |

国内直连、广告拦截和 FCM 保持原行为。`节点选择`、`自动选择`、`故障转移`及地域分组继续作为诊断和手动入口。

## 配置字段

`server/config/residential.json` 是本地私密配置，已经被 `.gitignore` 排除。部署时可改用 `GNS_RESIDENTIAL_JSON` Secret。

| 字段 | 说明 |
| --- | --- |
| `relay_group` | 中转测速分组名称，默认 `中转-测速` |
| `probe_url` | 云端检查家宽出口的地址 |
| `probe_timeout_ms` | 单个家宽代理的检查超时 |
| `exits` | HTTP 家宽代理列表，每项包含 `id`、`host`、`port`、`username`、`password`、`expected_ip` |
| `groups` | 业务分组到家宽出口 ID 的映射，一个分组可以配置多个出口 |

生成配置前会逐个检查家宽代理。只有成功返回出口 IP，并且与 `expected_ip` 一致的代理才会进入生成结果。没有通过检查的出口不会进入客户端配置，对应业务分组直接沿用原有节点策略。

客户端加载配置后，`家宽-<业务>` 分组继续对完整链路做 URL 测速。这样中转节点故障、家宽代理故障和线路变慢都会由客户端健康检查处理。

## 本地验证

```bash
cd server
npm ci
node --test
```

生成订阅时，`MIHOMO_BIN` 和 `SINGBOX_BIN` 指向可执行文件即可同时校验 Mihomo YAML 与 sing-box JSON。

当前仓库对应私有 GitHub 仓库 `lingion/swcc-residential`，Cloudflare Worker 名称是 `gns-residential`，独立路由是 `gns-residential.qdp.qzz.io/*`。GitHub Actions 每 30 分钟生成并部署一次，不会覆盖原来的 `gns-edge`。

订阅令牌、Cloudflare 凭据和家宽代理凭据只保存在 GitHub Actions Secrets 与本机的 `~/.config/gns/residential.env` 中，不进入仓库。
