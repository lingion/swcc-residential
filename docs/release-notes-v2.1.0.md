# swcc-residential v2.1.0

> First tagged release of the residential pool builder: mainland connectivity probing for free pools, isolated subscription lanes, and deadlock-free name dedup.

## What's in this line

- Residential (家宽) and relay node pools with automatic speed probing and tolerance-based switching.
- Main subscription and free pool are isolated; free subscriptions get mainland probing and the standard residential group.
- `workbuddy.ai` / `codebuddy.ai` international domains route to AI-Other first.

## Fixes in this release

- Four name-dedup loops could freeze the entire build when two nodes hit the 62-character cap; all four now terminate.
- An empty proxy string from free sources no longer cuts off retries.
- Anonymous http/socks relays are no longer discarded unconditionally.
- Free subscriptions no longer use bare UDP DNS (aligned to fake-ip + DoH + respect-rules), removing a guaranteed pollution path on mainland networks.
- Residential-group tolerance no longer drifts from the main subscription.
- YAML / sing-box split caches take the fast path consistently.

## Verification

- Tests: `npm test` 80 pass, 0 fail (deadlock regression locks verified red and green under subprocess hard timeouts; all local mocks).

---

# swcc-residential v2.1.0

> 家宽池构建器首个正式版本:免费池大陆连通性探测、订阅通道隔离与无死锁去重。

## 本线能力

- 家宽与中转节点池,自动测速与容差切换。
- 主订阅与免费池隔离;免费订阅接入大陆探测与标准家宽组。
- `workbuddy.ai` / `codebuddy.ai` 国际域名优先路由 AI-Other。

## 本版修复

- 四处节点名去重在 62 字符满名时可冻结整个构建,现全部可终止。
- 免费源代理空串不再掐断重试。
- 匿名 http/socks 中转不再被无条件丢弃。
- 免费订阅不再走裸 UDP DNS(对齐 fake-ip + DoH + respect-rules),消除大陆网络必污染路径。
- 家宽组容差不再与主订阅漂移。
- YAML / sing-box 分裂缓存一致走快路径。

## 验证

- 测试:`npm test` 80 通过 0 失败(死循环回归锁经子进程硬超时红绿双向验证;全部本地 mock)。