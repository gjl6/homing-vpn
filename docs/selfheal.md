# 自愈与健康检查（1.3.2）

本文说明 Homing 网关在 1.3.1 引入的功能级自愈机制、各组件的健康契约、故障注入验收方式与已知限制。

## 1. 为什么需要

1.2.x 的监督只到「进程是否退出」：runit/docker 会把崩溃的进程拉起来，但**进程活着、功能已经坏了**的场景（DNS 变成 fake-ip 导致打洞永远失败、内核接口被删、iptables 规则被清、mihomo 挂死、plumber 规则被外部清空、core API 假死、公告板发布失败）没有任何自动恢复，状态页也仍然显示"正常"。

1.3.1 把自愈拆成三层：

```
L3 监督层  homing-healthd   连续功能性失败才重启；退避 + 熔断 + 事件
L2 功能健康 core/stun/admin /readyz；plumb/proxy 心跳文件
L1 组件对账 core reconcile；stun 发布协调器；plumber 声明式规则；proxy 功能探测
L0 单次操作 所有 HTTP/命令/文件写带超时、重试、原子写
```

原则：**能在进程内修复的绝不重启**（重启会断隧道/会话）；只有持续失败才交给 healthd 重启，并带退避避免重启风暴。

## 2. 健康契约

### 2.1 HTTP `/readyz`

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| core | `127.0.0.1:51821/readyz` | 接口 UP、WG 私钥/端口/peer 与期望一致、地址、NAT 规则、ip_forward、探针回显 |
| stun | `127.0.0.1:51831/readyz` | 打洞 socket、STUN 最近成功、端点新鲜度、公告板发布状态、状态 HTTP |
| admin | `:51822/readyz` | core/stun 可达、/data 可写、自愈对账循环是否在跑 |
| healthd | `127.0.0.1:51825/healthz`、`/status` | 自愈守护自身存活；`/status` 给管理台展示 |

统一语义：`status=ok` / `degraded`（可告警，不重启）返回 200；`status=failed` 返回 503。`/healthz` 保持为纯 liveness。

示例：

```json
{"status":"ok","component":"core","version":"1.3.2","checks":{
  "iface":{"ok":true,"detail":""},"wg":{"ok":true},"addrs":{"ok":true},
  "nat":{"ok":true},"forwarding":{"ok":true,"detail":"IPv6 转发实际值 \"0\"（期望 1）"},
  "probe":{"ok":true}},"lastReconcile":"2026-12-06T00:39:29+08:00","reconcileErrors":0}
```

### 2.2 心跳文件（无 HTTP 的组件）

- `/data/health/plumb.json`：plumber 每 5s 写，`ok` 只有在出口规则全部收敛（或出口未启用）时为 true；45s 未更新视为失效。
- `/data/health/proxy.json`：proxy-runner 每 2s 写，remote 模式下要求「进程 + TUN + external-controller API」都正常；30s 未更新视为失效。
- `/data/health/stun-runner.json`、`plumb-runner.json`：runner 自身心跳（辅助排障）。
- `/data/health/events.json`：healthd 动作事件（保留最近 200 条，重启 healthd 后从文件恢复）。
- `/data/health/selfheal.json`：healthd 每 10s 快照。
- `/data/health/admin-events.json`：管理台自愈对账动作（保留最近 100 条）。

## 3. healthd 行为

- 探测周期 10s（`SELFHEAL_PROBE_INTERVAL` 可调）；连续 3 次失败才动作（HTTP 超时/503、心跳过期）。
- 心跳语义（1.3.1 起）：plumber/proxy 心跳**新鲜但 ok=false** 时只判 `degraded`，不重启——此时 runner 进程还活着，正在按自己的退避策略重试（mihomo 起不来时 5/15/60/180/600s），healthd 再重启只会重置退避、造成重启风暴。只有心跳过期/缺失/损坏才触发重启。
- 动作后会再用 `sv status`（all 模式）或容器状态（split 模式）复核真实状态；`sv start` 在「服务已被 runsv 自动拉起」等竞态下的非 0 退出不会误报失败、不会无谓重试。
- 动作：单容器 `sv -w 10 force-stop <svc>` + `sv start <svc>`（对 SIGSTOP 假死也有效）；分容器 `docker restart <container>`。
- 退避：15s → 45s → 2min → 5min；连续第 4 次动作后标 failed，降为 5min 探测、30min 最多动作一次；连续健康 10min 清零。
- 启动宽限 60s；`SELFHEAL_DRY_RUN=1` 只记录不动作；`SELFHEAL_ENABLED=0` 只探测告警。
- 可选出口门控：`/data/egress.json` 未启用或 `mode=tun` 时，不要求 proxy 心跳；避免分容器按需停掉出口容器时被误重启。

## 4. 各组件自愈点

### core

- 每 10s reconcile：内核 WG 设备与期望状态对比（私钥/端口/peer/PSK/allowedIPs/keepalive），**最小修补**（`UpdateOnly`，不做无谓 ReplacePeers）；接口被删除/重建时全量恢复。
- 地址收敛：补齐期望地址、删除漂移的 global 地址（保留 link-local）。
- NAT 收敛：`iptables -C` 检查，缺失时清理自己带注释的旧规则后重建；出口网卡变化自动跟随；IPv6 NAT66 在宿主内核不支持时退化为 IPv4-only 并只记提示。
- 探针回显：跟随隧道 IPv4 地址变化重绑，绑定失败/读错误退避重建，不再紧循环。
- peer 统计改为后台缓存，HTTP handler 不再因 wgctrl 查询卡死。
- 写 `/data/core-port` 供 stun-runner 跟随端口。

### stun

- STUN 服务器解析绕过容器 `/etc/resolv.conf`，直连公共 DNS（默认 223.5.5.5 / 119.29.29.29 / 8.8.8.8），过滤 fake-ip（198.18.0.0/15）等非法结果；每 10min 或连续 2 轮零响应时重新解析；缓存 last-known-good。
- 快重试：启动/失联期间 3s 发一轮（稳定后 10s 保活）；单轮 3s 内无任何回包即判定为零响应轮，连续 2 轮零响应约 **15~20s** 内触发重新解析；零响应/重解析后保持 60s 快重试，网络一恢复 **1~3s** 内重新拿到 STUN 响应。
- 端点采纳：任意 2 个以上服务器给出相同 mapping（绝对多数）当轮立即采纳；全体一致/单服务器当轮采纳；只有多数但回包不一致时才要求连续 2 轮，避免 NAT 抖动。端点变化发布最小间隔 5s。
- 发布协调器：endpoint.json → notify → on-change-cmd → DNS 全部带超时；失败指数退避重试（2s→5min），成功后继续每 10min 对账重发；`POST /reconcile` 立即触发。
- UPnP 幂等：查询映射（不支持查询的路由器回退为直接 Add）、端口变化删除旧映射、SIGTERM 删除映射。
- 中继防护：会话总数/单 IP 上限、buffer 池、UDP 缓冲区。
- `/readyz`：STUN 超过 2 个 keepalive（默认 20s）无响应 → degraded（快速重试中，界面约 20s 可见）；超过 `-stun-failed-after`（默认 10min）才 failed（避免网络侧封 STUN 时反复重启打洞进程、打乱仍可用的映射）。

### admin

- 15s 自愈对账循环：core 端口缓存、stun target 与 core 端口对齐、公告板状态检查并触发 stun 对账、endpoint 文件与 stun 状态一致性、出口/代理心跳新鲜度、remote 模式上游代理延迟探测。
- 状态真实性：不再用"配置开启"推导"进程在跑"；所有运行态带心跳新鲜度；打洞端点只在 `lastStunOk` 120s 内加入客户端候选。
- 配置原子写 + 快照回滚；STUN 配置合并写（保留 `target` 等未知字段）；端口变更后回读 core 并校验。
- 客户端配置按当前隧道网段注入 `probe.host/port` 与 `selfApi`，改网段后探针/自助接口自动跟随。
- `SIGSTOP` 假死由 healthd 重启；core 不可用时管理台仍可启动（显示降级）。

### plumber（出口策略路由）

- 5s 声明式 reconcile：期望/实际对比，补缺删余；TUN_SRC 每轮重算；SNAT 源地址变化自动更新。
- **fail-closed**：出口启用但 TUN 不可用/规则 3 轮未收敛时，给代理客户端加 blackhole（table=出口表+1），绝不回落到直连泄漏；恢复后自动移除。
- 规则被外部清空后自动补回（含 FORWARD/SNAT/ip rule/DNS REDIRECT）。
- `rp_filter` 等宿主 `/proc/sys` 写入失败只作为提示，不影响 IPv4 出口就绪判定。
- 可中断 sleep、退出最多 5s 清理。

### proxy-runner / mihomo

- 功能探测：进程存活 + TUN 存在/UP/有 IPv4 + mihomo external-controller `/version`（Bearer secret）。
- 连续 3 次失败或进程退出 → 退避重启（5/15/60/180/600s）；stderr 落盘 `/data/proxy/mihomo.log`，状态里带最后一条错误。
- remote 模式管理台每 60s 经 mihomo API 探测上游延迟并展示。
- 配置变更用内容哈希检测（不受秒级 mtime 影响）。

## 5. 配置项

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `SELFHEAL_ENABLED` | `1` | `0` 关闭重启动作（只探测告警） |
| `SELFHEAL_DRY_RUN` | `0` | `1` 只记录事件、不真正重启 |
| `SELFHEAL_STARTUP_GRACE` | `60s` | 启动宽限期 |
| `SELFHEAL_PROBE_INTERVAL` | `10s` | 探测周期 |

宿主机 sysctl 仍建议预置（`net.ipv4.ip_forward=1`；IPv6 需要 `net.ipv6.conf.all.forwarding=1` 才能转发 IPv6 隧道）。容器内 `/proc/sys` 通常只读，core/plumber 会把写入失败降级为提示并在日志/状态中给出宿主机命令。

## 6. 故障注入验收

仓库提供 `scripts/fault-inject.sh`，在网关宿主机上以 root 运行（会短暂中断隧道，仅供测试环境）：

```bash
sudo bash scripts/fault-inject.sh
```

覆盖场景：

| 场景 | 期望 |
| --- | --- |
| kill -9 stun / admin / healthd | 进程被拉起，readyz/页面恢复，healthd 状态回到 ok |
| 删除 homing0 | 接口、地址、WG peer、NAT 全部恢复，core readyz ok |
| 清空 core iptables 规则 | NAT/FORWARD 规则自动补回 |
| SIGSTOP core / admin | healthd 在阈值后 force-stop 并重启，事件可查 |
| 清空代理客户端 ip rule / FORWARD / SNAT | plumber 在下一轮补回 |
| 出口 TUN 丢失 | 代理客户端 fail-closed（blackhole），恢复后自动解除 |
| kill -9 mihomo（remote 模式） | proxy-runner 退避重启，心跳恢复 ok |
| 改隧道端口 | core 监听、stun target、公告板端点全部跟随；可回退 |
| 改坏 stun target 配置 | admin 自愈循环在 60s 内纠正 |
| 客户端配置 | `probe.host/port`、`selfApi` 与当前网段一致 |

1.3.1 在测试网关（Debian 12，单容器，host 网络，150% 缩放桌面客户端此前已联调）上的实测结果见发布说明。

## 7. 已知限制

- 单容器内 core/stun/admin 仍由 runit 做进程级拉起；healthd 负责"活着但失效"的场景，两者互补。
- 分容器模式下 healthd 需要 `docker.sock` 与 `docker` CLI（镜像已内置）；未启用出口时不会要求 plumb/proxy 心跳。
- IPv6 隧道依赖宿主机开启 IPv6 forwarding；容器通常无权修改，`/readyz` 只记录提示（不影响 IPv4 就绪）。
- 容器内无法改宿主 `rp_filter` 时，plumber 会给出宿主机 sysctl 命令提示，不视为出口失败。
- remote 代理的上游可用性探测依赖 mihomo `external-controller`（1.3.1 由管理台自动生成配置）；上游不可达时状态为 degraded，是否回退直连由出口配置策略决定（默认 fail-closed）。

## 8. 测试记录

- 2026-12-06 在 Debian 12 测试网关（单容器、host 网络、真实公网 + NAT/UPnP）执行 `scripts/fault-inject.sh`：**34 项全部 PASS（0 FAIL 0 SKIP）**，覆盖进程崩溃、接口删除、iptables 清空、core/admin SIGSTOP、plumber 规则漂移、出口 fail-closed、mihomo 被杀、healthd 自身崩溃、stun target 漂移、隧道端口变更、客户端配置注入与最终状态一致性；测试后隧道端口、出口配置与客户端代理开关均恢复原状。
- 1.3.1 额外回归（针对「代理/出口组件一直重启」问题）：把 mihomo 二进制移走并 kill 进程，模拟「runner 活着但 mihomo 起不来」——healthd 的 proxy restart 事件数不增加，状态显示 `degraded`（detail「组件运行中、功能未就绪（按自身退避重试）」），管理台出口页显示「代理 异常」；恢复二进制后 proxy 自动恢复 ok。1.3.1 故障注入仍为 34/34 PASS。
- 1.3.2 回归：STUN 投票与端点分槽修复后，在测试网关重复执行含 remote 代理出口的完整故障注入：**34/34 PASS（0 FAIL 0 SKIP）**；另用「只放行 IPv6 STUN 回包、阻断 IPv4 回包」模拟回包丢失：v4 槽在有效期内保留旧值，超过 5 分钟自动清空且不发布；`stun /readyz` 保持 ok（endpoint.detail 提示 IPv4 打洞不可用），恢复 IPv4 回包后 v4 槽自动恢复并重新发布。
- 恢复时延实测（同一测试网关，单次采样）：

| 场景 | 发现问题/检测 | 恢复完成 | 尝试次数 |
| --- | --- | --- | --- |
| stun 进程崩溃（kill -9） | stun-runner ≤2s 发现 | **2.8s 新进程启动、9.9s 端点可用** | 1 次拉起 |
| STUN 服务器部分不可达（可重新解析到新 IP） | **17.8s**（连续 2 轮零响应→重新解析） | 解除阻断后 **3.1s** 恢复 STUN 响应 | 1 次重新解析 |
| STUN 全部服务器不可用（按端口封） | **19.7s 状态降级可见**（2×keepalive，快速重试中） | 解除封锁后 **1.9s** 恢复端点 | 1 次重解析；healthd 重启兜底仍为 10min（重启修不了外部封禁） |
| core 进程崩溃（kill -9） | runit <1s | 0.16s 新进程、0.52s readyz ok | 1 次拉起 |
| 隧道接口 homing0 被删 | core reconcile 周期 10s 内 | 9.9s 地址恢复、10.1s readyz+peer 恢复 | 1 轮 reconcile |
| core iptables 规则被清 | 7.8s（含 readyz 复核） | 同左 | 1 轮 reconcile |
| core 假死（SIGSTOP） | 31.1s（healthd 3×10s 探测 + 动作） | 同左 | healthd 1 次动作 |
| mihomo 崩溃（kill -9） | proxy-runner ≤2s | 7.9s 新进程、9.9s proxy 心跳 ok | 1 次重启 |
| mihomo 假死（SIGSTOP） | 3×2s 探测 + 5s TERM 等待 | 17.0s 重启、19.3s 心跳 ok | 1 次重启 |
| 出口 TUN 丢失 fail-closed | 14.9s（plumber 3×5s） | blackhole 解除：4.9s | 3 轮失败 |
| 代理客户端 ip rule 被清 | — | 5.1s | 1 轮 reconcile |
| admin 的 stun target 漂移 | admin 对账周期 15s 内 | 9.2s | 1 轮对账 |

- healthd 动作上限：连续 4 次动作仍不健康 → failed（之后 5min 探测一次、30min 最多动作一次）；单次动作前的失败计数为连续 3 次探测失败。stun-runner 退避 2/10/60s 后固定 60s；proxy-runner 退避 5/15/60/180/600s 后固定 600s；core/plumber 为每周期无限对账。
- STUN 1.3.1 调优前后对比（同一测试网关）：进程崩溃端点恢复 **38.2s → 9.9s**；链路不可达检测 **72.7s → 17.8s**（恢复 14.9s → 3.1s）；服务器全封时异常可见 **626s → 19.7s**（恢复 23.7s → 1.9s）。
- 镜像内各组件单测：core / stun / admin / healthd 共 60+ 用例全部通过；`go vet`、交叉构建（linux/amd64、arm64）、`docker compose config`（单容器/分容器）均通过。
- 已知环境差异：该测试宿主容器内 `/proc/sys` 只读，plumber 的 `rp_filter` 写入会以「提示」形式出现（不影响功能判定），需要在宿主机执行对应的 `sysctl -w` 才能消除。

## 9. 1.3.2：STUN 端点与打洞修复

- **投票修复**：`handleSTUN` 之前收到第一台服务器的回包就删除事务记录，导致同一轮其余服务器的回包全部被丢弃（每轮只有 1 票）。1.3.2 保留事务到轮次结束，所有服务器回包都计入投票。
- **v4/v6 分族投票**：IPv4 与 IPv6 映射分开投票，避免混合平票（例如 5 台 v4 服务器映射互不相同时，唯一的 v6 回包也跟着被丢弃）。
- **v4 端点可信度**：只有「至少 2 台 v4 STUN 服务器看到同一映射」时才发布 v4 打洞端点（只配 1 台 v4 服务器时退化为单回包）；同一轮多台服务器映射互不相同 → 判定为对称 NAT，停止发布 v4，并在 `stun /status` 的 `v4Punch` 中给出原因。
- **分槽发布**：公告板模板变量 `{{endpoint}}`/`{{v4endpoint}}` 只填 IPv4；`{{v6endpoint}}` 填 `[IPv6]:隧道端口` 直连端点（未启用直连时回退 v6 映射）。`/data/stun/endpoint.json` 同步分 `v4`/`v6` 两个字段。
- **抖动去重**：v4/v6 槽内容没变化（例如端点短暂在 v4/v6 之间翻转）时不重复写 DNS；v4 端点保留 5 分钟有效期，避免回包短暂丢失就把公告板清空。
- **管理台**：端点候选公网优先、局域网只作兜底；「端点写入」与新客户端默认 Endpoint 不再写成局域网地址；概览页透出 `v4Punch` 原因。