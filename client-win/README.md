# 归途 Homing —— Windows 客户端（client-win）

Windows 桌面客户端：Go 1.27 + walk（原生 Win32 UI）+ wireguard-go 用户态隧道 + Wintun 虚拟网卡，
纯 Go、`CGO_ENABLED=0`，单 exe 发布。版本 **1.0.3**（界面重做 + 修复高 DPI 闪烁）。

面向用户的说明见 [`assets/README.txt`](assets/README.txt)（会随发布 zip 一起分发）。

## 功能

- 现代化主界面：顶部自绘「状态横幅」（状态色圆点 / 大标题 / 连接时长 / 最近握手 / 流量）+
  四张指标磁贴（探针 / 公告板 / 代理出口 / 物理网络）+ 分区式配置列表与操作区（见下方[界面](#界面)）
- 刷新与 DPI：状态没变化不重绘（避免闪烁）；窗口按屏幕工作区自适应并居中，支持 125% / 150% 等缩放
- 原生窗口 + 系统托盘（关闭窗口最小化到托盘；托盘菜单：显示主窗口 / 连接 / 断开 / 强制重建 / 退出，双击图标恢复窗口）
- 多配置：管理台下发的归途 JSON（`homing-profile/1`）与标准 WireGuard `.conf` 导入（文件对话框 / 粘贴），重命名、删除
- 隧道：Wintun 适配器 `Homing` + wireguard-go；netsh 配置地址 / MTU / 接口 metric / 端点旁路路由 / 默认路由 / DNS
- 健康检查与自愈：
  - 隧道内 UDP 探针 `10.8.0.1:51824`，活跃 10s / 空闲 30s
  - 探针失败 → 疑似 → 查 DNS TXT 公告板（绕过隧道）→ 端点热换 / softGrace 后软重建 → 候选轮换 / 完整恢复
  - 换网检测：2s 轮询物理网络签名（`GetAdaptersAddresses` + `GetBestInterface`），变化后 2s 防抖整条重建；重建后 12s 无握手自动再重建（最多 2 次）；换网后 3 分钟内疑似宽限缩短为 12s
- 公告板跟随：`profile.discovery`（record / dns / preferred / autoFollow），TXT 查询三重绕隧道（物理 DNS + `IP_UNICAST_IF`/绑定源地址 + 临时 /32 物理旁路路由）
- 代理出口自助接口：`GET/POST http://10.8.0.1:51822/api/self/proxy`（经隧道，3s 超时）
- 开机自启：schtasks ONLOGON + HighestAvailable（计划任务 `HomingWinClient`）
- 日志：界面事件面板 + `%ProgramData%\Homing\logs\` 按天滚动 + 一键导出
- 单实例（`Global\HomingWinClient-1.0.3` 互斥体）、UAC 提权重启、Windows 关机/注销清理钩子
- 异常退出兜底：清理计划写入 `state.json`，下次启动先执行残留清理（删除旧旁路路由 / 还原 DNS）

## 界面

进一步美化后的主窗口（1.0.2 起；1.0.3 修复高 DPI 下的闪烁并自适应小屏）：浅灰底 + 白色圆角卡片、分区标题、统一字体（Microsoft YaHei UI / Consolas），
状态用颜色区分（绿=已连接、琥珀=连接中/等待握手、红=自愈中、灰=未连接）。

| 未连接 | 已连接 |
| --- | --- |
| ![未连接](docs/ui-idle.png) | ![已连接](docs/ui-connected.png) |

布局说明：

| 区域 | 内容 |
| --- | --- |
| 状态横幅 | 状态圆点 + 状态标题 + 当前配置 / 端点 / MTU / 后端；右侧连接时长、最近握手、累计流量 |
| 操作栏 | 连接 / 断开 / 强制重建（主操作，38px 高） |
| 指标磁贴 | 探针（状态+间隔）、公告板（记录/v4/v6）、代理出口、物理网络（换网/重建次数） |
| 配置列表 | 名称 / 端点 / 说明 / 状态（「当前连接」绿色高亮），双击一行直接连接 |
| 操作区 | 导入 / 粘贴导入 / 编辑 / 重命名 / 删除 / 公告板 / 代理出口 / 导出日志 / 设置 / 关于 |
| 运行日志 | 最近 250 行，等宽字体，自动滚动 |

截图由 `--ui-screenshot` 自检直接渲染窗口生成（无人值守/无可见桌面也可用）；
`HOMING_UI_DEMO=1` 可注入一份「已连接」演示状态用于核对配色（不影响真实隧道逻辑）。

刷新策略（1.0.3）：后台每 2 秒同步一次状态，但**内容不变就不重绘**（状态横幅/磁贴比较全部字段，
配置列表比较行内容，按钮比较 enabled 状态，日志比较文本）；自绘卡片改为「无擦除 + 整块背景自绘」，
并去掉了 1.0.2 主窗口的 `WS_EX_COMPOSITED`（整窗双缓冲）——该扩展样式在高 DPI 缩放/大窗口下
会让任意子控件刷新都触发整窗重绘，表现就是「配置列表一直在闪」。窗口初始尺寸也会按屏幕工作区
自动收紧并居中（150% 缩放的小屏上不会超出屏幕）。

## 目录结构

```
client-win/
  cmd/homing-win/          入口：GUI、--selftest、--dry-run-connect、--ui-selftest、--ui-screenshot、--version
  internal/app/            应用层：本地存储、daemon 装配、单实例、UAC、自启、关机清理
  internal/daemon/         单 goroutine 状态机：探针/疑似恢复/换网重建/强制重建
  internal/tunnel/         wireguard-go + Wintun + netsh 执行 + 状态/清理落盘
  internal/netcfg/         netsh 命令生成（纯函数，可注入 fake runner 断言）
  internal/netmon/         物理网络采集/签名/路由选择（iphlpapi）
  internal/discovery/      DNS TXT 公告板查询（绕隧道）
  internal/selfproxy/      隧道内代理自助接口客户端
  internal/store/          %ProgramData%\Homing 持久化（profiles/settings/logs）
  internal/ui/             walk 主窗口 + 托盘 + 对话框；theme.go 主题/自绘卡片；screenshot.go 截图诊断
  docs/                    界面截图
  third_party/wintun/      wintun.dll 0.14.1（amd64）+ LICENSE
  assets/                  图标（ico/png）与用户 README.txt
  examples/                示例配置（占位密钥，仅用于 dry-run 演示）
  tools/genicon/           图标生成器（go run ./tools/genicon/main.go）
```

## 数据目录（%ProgramData%\Homing）

| 文件 | 说明 |
| --- | --- |
| `profiles.json` | 已导入配置（原文 + activeId）|
| `settings.json` | 设置（开机自启、上次配置）|
| `state.json` | 隧道清理计划（连接成功时写，正常断开删除；异常退出后下次启动清理）|
| `logs/homing-YYYYMMDD.log` | 按天滚动日志 |

## 构建与验证

```powershell
cd client-win
$env:CGO_ENABLED = '0'
go build ./...
go vet ./...
go test ./...          # 单元测试：profile/netcfg/netmon/tunnel/daemon/discovery/selfproxy/store
```

打包 + 上传（仓库根目录执行）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-win.ps1            # 构建 + zip + 上传 .22 + HTTP 校验
powershell -ExecutionPolicy Bypass -File scripts/build-win.ps1 -SkipUpload # 只构建
```

产物：`client-win/dist/homing-win-1.0.3-amd64.zip`（`homing-win.exe` + `homing-win-console.exe` + `wintun.dll` + `wintun-LICENSE.txt` + `homing.ico` + `README.txt`）与 `.sha256`。

> exe 必须内嵌 Windows manifest（Common Controls 6.0），否则 walk 创建 ToolTip 时会报
> `TTM_ADDTOOL failed` 直接启动失败。资源已提交为 `cmd/homing-win/rsrc_windows_amd64.syso`
> （由 `homing-win.exe.manifest` + `assets/homing.ico` 经 rsrc 生成），构建脚本会自动重新生成。

## 命令行诊断（不需要管理员）

```
homing-win-console.exe --version
homing-win-console.exe --selftest
homing-win-console.exe --ui-selftest                 # 创建主窗口 2 秒后自动退出，验证 walk/资源
homing-win-console.exe --ui-screenshot <png>         # 渲染主窗口并保存截图后退出（美化/排障用）
homing-win-console.exe --ui-frames <目录>            # 连续抓帧到目录，排查闪烁（HOMING_UI_FRAMES="count,ms"）
homing-win-console.exe --dry-run-connect <配置文件路径 | 本地配置序号/名称/ID>
```

`--dry-run-connect` 会打印解析后的端点、端点物理旁路、以及将执行的完整 netsh 命令（连接 + 清理），
但**不会**创建适配器、不会执行任何命令。

## 已知限制

- 真实隧道端到端连接需要管理员权限，未在开发机做 E2E（开发机无法自动通过 UAC）；已用单元测试 +
  `--selftest` + `--dry-run-connect` 覆盖，真实连接由用户在管理员环境验证。
- Windows 没有内核 WireGuard 实现，恒为用户态后端；`wintun.dll` 必须与 exe 同目录
  （wireguard-go 只从 exe 目录 / System32 加载）。
- 若系统同时运行其它 VPN/代理（Clash 等）可能存在路由 / DNS 冲突；建议先退出其它 VPN。
- 首次启动杀毒软件可能拦截 `wintun.dll`，需加入信任。
- exe 已通过 rsrc 内嵌 manifest（Common Controls 6.0，修复 `TTM_ADDTOOL failed`）与图标；
  若自行构建，请保留 `cmd/homing-win/rsrc_windows_amd64.syso` 或让 `scripts/build-win.ps1` 重新生成。
